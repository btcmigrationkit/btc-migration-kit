# Changelog

## 0.2.0 (2026-12-17)

The audit of 2026-12-16, fixed: seven reports, one for each part of the kit (its core, its sources
of facts, the plan, the PSBTs, the custodian mode and the local API, the outer surfaces, the check
after the broadcast), and a cross-check with pq-exposure. Its 135 findings (1 High, 7 Medium, 54
Low, 73 Informational) are all fixed, each with the test that shows it. Some public items of the library crates change, so this is
0.2.0, not 0.1.6: the section below says what to change. Release notes:
[docs/release-notes-0.2.0.md](docs/release-notes-0.2.0.md).

### Changed (breaking for the library crates)

* **`bmk-core`: a key's accepted encodings are a type, not a boolean** (audit of 2026-12-16,
  BMK-CORE-11). `keys::key_x(bytes, forms)` and `EvidenceIndex::publish_key(bytes,
  forms, at)` take `keys::KeyForms::{Sec, SecOrXOnly}` where they took `allow_xonly: bool`: write
  `KeyForms::Sec` for `false` and `KeyForms::SecOrXOnly` for `true`. No level changes.
* **`bmk-core`: `Disclosure::PublishedKey { x, encoding }` is `{ x_coordinate, encoding }`**
  (BMK-CORE-12). The report's JSON is unchanged (`public_key_x`).
* **`bmk-scan`: `derivation_reach` returns `ReachError<E>`** (BMK-CORE-17): `Callback(E)` carries the
  callback's own error unchanged, and `WrongAnswerCount` refuses a callback that answers another
  number of scripts than it was asked for, where the rule panicked. Map `Callback` back to your
  error type; the reach itself is unchanged.
* **`bmk-psbt`: `write`, `convert` and `for_signer` take `Degradation::{Refuse, Allow}`** where they took
  `allow_degraded: bool` (BMK-PSBT-20): `Refuse` for `false`, `Allow` for `true`.
* **`bmk-plan`: the check after carries its kind, transaction and outpoint, and holds the versions of
  a plan itself** (BMK-BCAST-01 to 05, 12, 13). `AfterCheck` gains `kind` (`CheckKind`),
  `transaction` (`TransactionRef`) and `outpoint`; `After` gains `spent_elsewhere`, `families` and
  `notes`, and `ok()` is false on an alert (`alert()`); `transactions_after` takes the version and
  `CheckOptions` (the confirmations, the finalized transactions and the confirmed transactions of
  the facts after, `ConfirmedTransaction`); `verify_versions` and
  `check_reports` are new, and `bmk_ops::migrate::after_versions` and the custodian's export read
  them. New plan warnings `FeeLargeShare` and `ShowsKeyOfKept` (the enum is `#[non_exhaustive]`).
* **`bmk-ops`: `PlanFile` carries its `network`, typed** (BMK-BCAST-10), and `read_earlier` takes a
  `bitcoin::Network`; `after_with` and `AfterRequest` are new; `finalize` makes the kit's own PSBT
  again from the plan (BMK-PSBT-21).
* **`bmk-inputs`: `files::write_whole`, the one whole write of every program of the kit**
  (BMK-SURF-16), and `account::{key_path, written_path, account_path, is_account_purpose}` are public
  (BMK-PLAN-19).

### Changed (formats and outputs)

* **Plan fingerprints change** (BMK-PLAN-10, 11, 14). The fee of a planned transaction is the rate
  times its virtual size rounded up, never under the rate the plan states per virtual byte: a
  transaction whose weight is no multiple of four pays one sat or so more, and the regtest migration
  vectors (`vectors/migration/migration-vectors-1.json`) are made again (every plan, PSBT, answer
  and transaction of their cases). `bmk-custody` checks the rate paid the same way. A plan names in
  its `warnings` a fee above half of what a transaction moves (`fee_large_share`) and a small output
  kept on an address the transaction spends from (`shows_key_of_kept`, which `bmk` said before
  outside the plan's file); the window says both. The plans recorded on the main network are
  unchanged: their weights are multiples of four, and none of them fires a new warning.
* **`bmk after` exits 8 on an alert** (BMK-BCAST-06): a payment to a migrated script, or planned
  inputs spent by a transaction no version of the plan made (`ALERT:`, BMK-BCAST-05); 7 now means
  "not complete yet, run it again later". Each line names its transaction (`tx-N`), `--json` writes
  the API's object, `--finalized` fixes the txid of a transaction with a legacy input
  (BMK-BCAST-03), and `--facts-after` says whether the server knows a transaction that waits
  (BMK-BCAST-11). A report after read from a partial history adds a `note:` line (BMK-BCAST-14).
  The vector `deposit-after-migration` exits 8.
* **The local API's `after` answers `alert`, `spent_elsewhere`, `transactions` and `notes`, each
  check with its `kind`, `transaction` and `outpoint`**, and takes `finalized` and `facts_after`;
  `custody_export` takes `earlier_plans` (schema/bmk-api-1.json, docs/API.md). `bmk-custody export`
  takes `--earlier-plan`, repeatable (BMK-BCAST-12).
* **`bmk finalize`'s broadcast advice names the file `--out` wrote**, quoted for the shell, and the
  transaction when the plan has several (BMK-BCAST-08); it says that the server's answer must be the
  txid printed, and posts with `curl -sS` (BMK-BCAST-09).

### Security

* **`bmk finalize` checks the signatures the kit's own PSBT carries** (BMK-PSBT-01, High). The PSBT
  given with `--psbt`, or as the API's `psbt`, was taken as it was, and only the answers' signatures
  were checked: a signer's answer given there by mistake, signed `SIGHASH_NONE`, gave a transaction
  whose outputs anyone could change. Every signature now passes the same checks wherever it comes
  from (sighash `ALL`, the descriptor's key), and the kit's PSBT is made again from the plan
  (BMK-PSBT-21).
* **The planner refuses what would give a wrong plan** (BMK-PLAN-01 to 03, Medium): output values
  whose sum overflows or passes the 21 million bitcoin, the same output given twice, and a
  destination that derives a script the plan spends or keeps.
* **A server can no longer stop a reading by a panic** (BMK-SRC-01 and 02, Medium): the amounts of a
  waiting transaction are summed with a check, and an Esplora chunk size at the end of the address
  space is refused.
* **The other findings, Low and Informational**, fixed in the same way: among them, a key's origin
  checked against the key it describes (BMK-PLAN-08), a script given at two levels no longer split
  between kept and moved (BMK-PLAN-05), the check after refusing a missing outpoint or tip
  (BMK-PLAN-06), the UR and BBQr decoders refusing a part of another code (BMK-PSBT-08, 09), tip
  heights read on 64 bits (BMK-SRC-03), a server's words bounded and cleaned before they reach the
  terminal (BMK-SRC-04, 05), the RPC cookie wiped from memory (BMK-SRC-08), the index cache written
  whole (BMK-SRC-13), and a panic made an error wherever a file's shape did not match
  (BMK-PSBT-02, BMK-PLAN-09).

### Fixed

* **A migration whose new outputs were spent since is checked as arrived, not alerted.** Found when
  the pictures of this release were taken again on the main network's migration of 2026-12-14: its
  new output had been spent since, so the report after, which holds only unspent outputs, no longer
  showed it, and the check said the planned output would not arrive and alerted that the old output
  was spent by a transaction no version of the plan made, while the plan's own fee bump had spent
  it. Given the facts after (`--facts-after`, the API's `facts_after`, which the window always
  gives), the check finds the planned transaction among their confirmed transactions and counts its
  outputs as arrived at its block, spent since; a transaction of the same inputs that pays other
  outputs still raises the alert. Without the facts after, the check is as before
  ([MIGRATING.md](docs/MIGRATING.md)).
* **`bmk-facts light` sends each request to an Electrum server in one write, with `TCP_NODELAY`.**
  The request and its line break went in two writes, and Nagle's algorithm could hold the line break
  back for about 40 ms on Linux, which made the pacing between requests uneven.
* **The limits of the reading found by the cross-check with pq-exposure** (audit of
  2026-12-16, BMK-PQX-01 to 04). `bmk-facts esplora` no longer refuses a script of more than 100,000
  transactions read at the tip: the server's counts of it go into the facts (`scripts[].spend_count`,
  which shows the key of a P2PKH, P2WPKH, P2SH or P2WSH script that was ever spent), its unspent
  outputs are listed and proven, and the facts say its history was not read; at a past block
  (`--height`) it is refused, saying why. `--height` below block 227,931 on the main network (BIP 34)
  is refused with the reason and what to do. A script given as `raw()` or `addr()` has the other
  forms of its key hash or script hash asked as neighbours, so a key published through a sibling
  script is found (pq-exposure's tv07). When a wallet script commits to the genesis coinbase's key,
  which no index by script lists, the facts carry it as published at height 0 (tv10).
* **The check after is tied to the wallet and the network of the plan** (BMK-BCAST-01, Medium; 02):
  `bmk after`, the API's `after` and the custodian's export refuse a report after that does not scan
  every input the report before scanned, or of another network than the plan's. A report of the new
  wallet alone made "a spent output is gone" hold for nothing and hid a deposit on a migrated address.
* **Legacy outputs arrive only from one transaction at their planned places** (BMK-BCAST-03), or at
  the txid of the finalized transaction given.
* **A plan made again checks what its newest version keeps as kept** (BMK-BCAST-04): an output an
  earlier version spent and the newest keeps is no longer required gone once a version arrived, and
  the migration can complete. The rule lives in `bmk-plan` alone: the window asks the kit once, with
  the earlier plans, and reads its answer (BMK-BCAST-13); the custodian's export counts arrivals by
  it (BMK-BCAST-12).
* **The confirmations asked are from 1 to 10,000** in `bmk after`, the API, `bmk-custody export` and
  the window (BMK-BCAST-07).
* **A destination under the other network's coin type is refused by `bmk plan`** (BMK-PLAN-04), and
  the destination's chain is read by the inputs' own path rule (BMK-PLAN-19).
* **`bmk finalize` makes the kit's own PSBT again from the plan** (BMK-PSBT-21): a signed answer given
  with `--psbt` lends it no signature.
* **One clock, one whole write, one log limit** (BMK-SURF-11, BMK-CUST-15, BMK-SURF-16, BMK-CUST-14):
  `bmk` and the window refuse a clock before 1970 instead of reading time 0; `bmk`, `bmk-custody`,
  `bmk-facts` (its facts too, which it wrote in place) and the window write through one function;
  `bmk` reads the audit log up to 64 MiB, as the other writers do. The window's refusals repeat a
  server's words by `bmk_sources::server_text`.
* **The custodian window asks for the policy before the kit refuses** (BMK-CUST-11): with an audit log
  open, writing the PSBTs and finalizing wait for the policy, as the API now requires.

* **Audit of 2026-12-16, outer surfaces and supply chain (BMK-SURF).** The window saves a
  plan, a PSBT, a transaction, an export or a PDF whole or not at all, as `bmk` writes them: a full
  disk or a window stopped mid-write leaves the file that was there. The address-check pages stop
  using the WebAssembly module after a trap (a panic aborts it) and say it failed, until the page is
  reloaded, instead of calling an instance in no known state or calling the trap "not an address".
  The module is rebuilt (`wasm/pkg`, `wasm/pkg-page`): its source names its steps and values, and
  its refusals are unchanged. The workflows' scripts expand no expression (the matrix and the
  version reach them as variables), and the desktop CI installs its browser test modules by
  `npm ci` from a committed lock file.

* **Audit of 2026-12-16, custodian mode and local API (BMK-CUST).** No writer of the audit
  log (`bmk`, `bmk-custody`, `bmk-api`, the window) appends to a log whose last line lost its line
  break, which merged two entries and broke the chain for good. `bmk-custody` refuses an option its
  subcommand does not take, named by its position (a misspelt `--log` ran the check unlogged and
  exited 0), and `export` writes its files only once its log line can be appended. An approver's
  name holds 1 to 64 characters, counted as characters, and no control character. `bmk-api` refuses
  with 403 a request that names an `Origin`, or on the loopback address a `Host` that is no loopback
  name, even with the cookie; it binds its address or socket before it writes the cookie, so that a
  second server cannot lock out the clients of a running one; and, where it reads a cookie the user
  made, it holds the secret, not the whole line, to 32 characters. A refusal no longer repeats a
  plan's network, or a report's facts digest, that is not one.

* **`bmk-api --socket` refuses a path too long for a Unix socket, plainly and before the cookie is
  written.** A socket's path takes at most 103 bytes on macOS and 107 on Linux; a longer one made
  the server write the cookie, then stop with "cannot bind the socket: path must be shorter than
  SUN_LEN". It now exits with code 2 and says how long the path is, the limit of the system, and to
  give a shorter one, such as one under `/tmp`; the path itself is not repeated. The help and
  [the local API](docs/API.md) give the limit (`crates/bmk-api/tests/socket_path.rs`).
* **The API's tests bind their sockets in a short directory under `/tmp`**, removed after them,
  rather than under the target directory: with a long `CARGO_TARGET_DIR` the socket's path went
  over the limit (111 bytes seen) and the tests failed for their environment, not for the code.
* **Found by the single test pass after the audit's fixes.** The least rate a fee bump must pay,
  which the plan's mempool warning names, is searched by halving, at most 64 steps: the walk one
  tenth of a sat/vB at a time never ended for a fee near the largest 64 bits hold (no fee the facts
  allow, the supply bounding them). `bmk-custody` names the rate a plan pays over its virtual size
  rounded up, as the planner pays it (a plan made at 2 sat/vB read 2.005). The outputs a
  `shows_key_of_kept` warning names follow the order of their outpoints, not the order the wallet's
  outputs were given in, which changed the plan's digest. `bmk finalize` given a transaction, or a
  signer's answer, where the kit's PSBT goes refuses it as the wrong file (exit 7), where it asked
  for `--prev-txs`, an option it does not take (exit 3). The window's check after of several
  versions of a plan names no one plan when a transaction is counted in several, and its development
  server opens the audit log only when `--log` names one, as the person's window does.
* **Recorded files.** The example `crates/bmk-ops/examples/data/wpkh-at-rest.json` and the PSBT of
  `crates/bmk-transport/examples/qr_parts.rs` are copied again from the migration vectors made again
  (BMK-PLAN-14, BMK-BCAST-06). The test of the published vectors holds the new sum of the vectors
  with the version and digests set aside (`bd90c199...71727134`, it was `777d6739...521db9ec` from
  v0.1.2 to 0.1.5). The files of the main network's matrix (`examples/mainnet-matrix-2026-12/`) are
  unchanged: every plan, PSBT and transaction is made again to the byte; the local API's finalize
  answers hold one check more per transaction and per input, its check after answers carry the new
  members, and its first plan checked alone alerts on the inputs its second plan spent (exit 8, not
  complete with the plans after it); the custodian's export adds an empty `spent_elsewhere` and is
  the recorded one to the byte without it. The no-network inventory names the two library files the
  audit gave some I/O: `bmk-inputs/src/files.rs` (the file system alone, BMK-SURF-16) and
  `bmk-custody/src/log.rs` (the `Read` trait alone, BMK-CUST-14).

## 0.1.5 (2026-12-16)

The chain read with more care, and checked against the main network: `bmk-facts light` asks a public
Electrum server politely and bounds what it fetches, `bmk-facts esplora` reads the chain as it stood
at a block, the kit is held to known answers for real outputs at block 975,019, and the watch-only
wallet of the user's own Bitcoin Core is proven on signet. The site has a page on BIP 362, learn
pages on the proposals around it, a presentation video, and its pages, the crates and the npm
package name the kit "BTC Migration Kit" for the engines and registries that list it. Release notes:
[docs/release-notes-0.1.5.md](docs/release-notes-0.1.5.md).

### Changed

* **`bmk-facts light` asks a public Electrum server politely, and no longer reads for hours.** A
  public Fulcrum read with the kit got batches of 100 calls at once, and a transaction of 24,313
  inputs made the reading fetch some 24,460 previous transactions, without a bound or a word. A
  server not on this machine is now asked 10 calls a batch (`--batch-size N`, 1 to 100) and one
  request a second at most (`--request-interval MS`, as `esplora` has), and at most 2,000 previous
  transactions are fetched (`--max-prevout-fetches N`, which `esplora` takes too, with the same
  default for a server not on this machine). A transaction that would need more is left out of the
  facts; their `source` text and the error output say how many and what they would have needed, and
  what it alone would show is not evidence: an output comes out `UNDETERMINED` for it, never at a
  lower level. A server on this machine is read as before. `light` now also warns, as `esplora`
  does, that a server not on this machine sees every script of the wallet, which the guide already
  said (`crates/bmk-sources/tests/light_pacing.rs`).

### Added

* **`bmk-facts esplora --height H`** reads the chain as it stood at block H of the server's best
  chain: block H's header and first transaction are checked as a tip's are, every history entry
  above it is left out and the mempool is not asked. **`--request-interval MS`** spaces every
  request by MS milliseconds, for a public server that asks for one request a second. Neither
  changes the facts of a reading at the tip (`crates/bmk-sources/tests/fix4_esplora.rs`).
* **Known answers at block 975,019**, in `vectors/known-answers-975019/`: 103 real outputs of 40
  scripts of the main network, of every output type, with the level BIP 362 gives each at the block
  of the exposure census the site shows. Their facts were read from mempool.space and from
  blockstream.info with `bmk-facts esplora --height 975019`, and kept only where the two servers
  agree to the byte; each level was established by rules written apart from the kit's code, and
  checked against the lookups of btc-exposure-index. The kit's tests replay them offline
  (`crates/bmk-sources/tests/known_answers_975019.rs`), and `refetch.mjs` reads them again from the
  chain; its offline parts run in the step `vectors` of the CI.
* **`bmk-facts wallet` proven on signet**, the watch-only wallet of the user's own Bitcoin Core, so
  far proven on regtest only: the five signet addresses of the kit's first proof of concept, read
  by a pruned Bitcoin Core 32.1 node rescanned from 2026-09-16 and by mempool.space's Esplora at the
  same block 335,271, gave the same 83 transactions, the same 16 unspent outputs and the same
  levels. The run is recorded in [examples/signet-wallet-2026-12](examples/signet-wallet-2026-12)
  and replayed offline by `crates/bmk-cli/tests/signet_wallet.rs`.

### The library

No published crate's code changes: code written for 0.1.4 builds unchanged, and the reports are
the same but for the tool's version. What crates.io shows changes:

* **The descriptions name the kit "BTC Migration Kit"**, as the site and the window do, where they
  wrote "btc-migration-kit" or "the migration kit"; so do the internal crates', the window's and the
  npm package's.
* **Keywords people search by**: `bip362` on every package whose description names BIP 362 and on
  `bmk-custody` and `bmk-finalize` (`bmk-inputs` takes it for `bip380`), `quantum` on `bmk-core` for
  `classification`, `exposure` on `bmk-scan` for `report`; the npm package has thirteen keywords
  instead of five (`bip-362`, `public-key-exposure`, `taproot` and `quantum` among them).
  `scripts/repo-checks.mjs` holds the keywords to what each registry finds, and every description
  to the kit's name.

### The site

* **A page on BIP 362**, [btcmigrationkit.com/bip-362/](https://btcmigrationkit.com/bip-362/), in its
  16 languages: an address or a `scriptPubKey` classified in the browser, its history read from a
  public server on request, the BIP's table of output types and its script vectors as samples. It
  runs `wasm/pkg-page/`, the module with one more export, `classify_script`; the module of
  `wasm/pkg/` and the npm package change only by the version they state.
* **Learn pages on the proposals around BIP 362**, in the 16 languages: P2MR explained and compared
  with Taproot, BIP 361 explained, BIP 360, BIP 361 and BIP 362 compared, and "do you have to wait
  for BIP 360?". Their facts were read in the BIPs on 2026-12-14, and the page on BIP 362 links to
  them. The site no longer says the kit is not audited: its FAQ tells how it is tested.
* **The presentation video** in the home page's hero, whole on the first screen, its words in the
  16 languages: the site's own picture of it until a click, then YouTube's player
  (youtube-nocookie.com) in a window of the page; nothing is asked of YouTube before the click. The
  privacy section and [PRIVACY.md](PRIVACY.md) say so.
* **The kit's name for the engines**: every page's structured data names the kit "BTC Migration
  Kit", with `btcmigrationkit` and `btcmigrationkit.com` as its other spellings, and points to its
  pages elsewhere (the GitHub organisation and repository, `bmk-core` on crates.io, the npm
  package); the build stops if a page names the kit otherwise. The card text that link previews
  show and directories copy describes the whole kit in the 16 languages, under 200 characters,
  never "free".
* **IndexNow**: the site holds its key file at its root, so that Bing and the other engines that
  take the protocol can be told of its new pages.
* **A visitor's own language**: whoever arrives in a language their browser does not put first is
  offered theirs, in it, and taken to the same page (`web/lang-offer.js`). Nothing is kept on the
  device: the offer is not made from one page of the site to the next, which the pages tell by
  their referrer, now sent to their own origin (`same-origin`) and still to no other.
* **The download page** offers 0.1.5.

### The CI

* The desktop app's checks run in their own workflow (`.github/workflows/desktop.yml`), on every
  push as before. The site is published once every job of `ci` passed, and no longer waits for
  them: the app is not what the site serves.
* The records of what 0.1.4 published were taken again after its release
  (`scripts/audit3-data/`). They now tell each attempt of the release's run before the one that
  published, and a job of a release may have been run again only because no machine took it.

## 0.1.4 (2026-12-14)

The hardware signers on Bitcoin's main network: the Coldcard Q and Mk4, the Keystone 3 Pro, the
Passport, the Jade, SeedSigner and the Krux, each run from its maker's published source without the
device, made a new seed, gave its public export to the command line of 0.1.3, signed a migration of
real bitcoin by its own way (the microSD card, BBQr or UR codes shown to its camera), passed the
check after, and sent the coins back. What they found is fixed here: the kit reads their exports as
they show them, takes an account's own receive chain as the destination, writes each descriptor it
read, and `bmk plan` takes extended public keys. The NGRAVE ZERO joins the signers, the eleventh,
from NGRAVE's published specification; it has not been tried on the device. The guide has a section
for each device. Release notes: [docs/release-notes-0.1.4.md](docs/release-notes-0.1.4.md).

### Security

* **A destination read from an export is still one the scan derived.** Under a partial history, the
  receive chain of an account given as `<0;1>` is taken as the destination only once the plan has
  derived the scan's scripts again, by the scan's own rule, and found each input's number in the
  report; a destination no scan derived is refused as before, and a plan not given every file or key
  the scan was given says what to give ([THREAT-MODEL.md](THREAT-MODEL.md)).
* **The fountain parts of an account's code are read within bounds.** The bounds of 0.1.3 stay
  (1,000 parts, a message of 64 KiB); the mixed parts kept while a code is rebuilt weigh at most four
  times the message, 1 MiB at least, and a part past that is set aside as a lost one. A message
  rebuilt wrong fails its CRC-32, and the pure parts, all given, are still the message whatever the
  mixed ones say.
* **An NGRAVE `sign-response` is read field by field**: each field once, a request-id of 16 bytes, an
  origin of 256 bytes at most, the message bounded by a PSBT's bound and 512 bytes of envelope; its
  signature is then held to the plan as any answer.
* **What `bmk scan` writes.** Each descriptor it read, the extended public keys in it included, goes
  to its error output, the person's terminal, never to the report.

### Fixed

Found by the signers on the main network, with the command line of 0.1.3 (Fixed and Added, each with
its tests in the five classes):

* **The receive chain of an account read from an export is a destination** (Jade, Keystone 3 Pro).
  With facts read from a server, the receive chain `.../0/*` of an account given as `<0;1>` was
  refused, "must be scanned as a descriptor of its own", though the server had been asked about its
  scripts: the plan now counts them again from the descriptors and files given to it, as above
  (`crates/bmk-cli/tests/fix4_destination.rs`).
* **The Keystone 3 Pro's export is read** (firmware 4.0.2, "Connect Software Wallet" for Sparrow).
  Each key's children path carries its depth, a field BCR-2020-007 has, which was refused: the
  receive chain is now read with or without a depth that fits a byte, and any other field or value
  is still refused (`crates/bmk-inputs/tests/fix4_keystone.rs`).
* **An animated code is rebuilt from whichever of its parts suffice** (Keystone 3 Pro, SeedSigner).
  After its first parts, a device shows only parts mixed by the fountain code of BCR-2020-005, and a
  reading begun late was refused. The account's code is now rebuilt from pure or mixed parts, as the
  `ur` crate draws them; parts that do not suffice are refused with what to give
  (`crates/bmk-inputs/tests/fix4_keystone.rs`, `crates/bmk-ops/tests/fix4_keystone_ur.rs`,
  `crates/bmk-cli/tests/fix4_devices.rs`).
* **A key with its origin is read as the one type its purpose names** (Krux). An `xpub` or `tpub`
  whose origin's path starts with `44h`, `49h`, `84h` or `86h` is read as `pkh`, `sh(wpkh)`, `wpkh`
  or `tr` only, where 0.1.3 read the four types; the other forms of the key stay neighbour scripts,
  proofs that the key was shown. Without an origin, under another purpose, or with a SLIP-132 version,
  nothing changes. From the Krux's two keys the kit derives 81 wallet scripts and 17 neighbours
  instead of 321 and 14 (`crates/bmk-cli/tests/fix4_devices.rs`,
  `crates/bmk-sources/tests/fix4_devices.rs`).
* **Sparrow's "Output Descriptor" export is planned** (Sparrow 2.5.7). The file writes its wallet as
  `<0;1>` and again as `/0/*` and `/1/*`: the server was asked about each script once, the scan
  derived each twice, and `bmk plan --accept-partial-history` refused, "asked about 81 wallet scripts
  and the report's scan derived 162", though both had the same files. A descriptor of a file that only
  writes again what others of the file write is now passed over: a script described twice is one
  script, derived, counted and listed once, by `bmk-facts`, `bmk scan`, `bmk plan` and the API (the
  window already skipped the repeats; the WebAssembly module reads no descriptor file). A report that
  0.1.3 made of such a file holds the repeats: read the facts and scan again
  (`crates/bmk-cli/tests/fix4_sparrow.rs`).
* **A script written two ways is counted once** (found while fixing the one above): an address list
  beside the descriptor that derives its addresses, an `addr()` of one of them, a chain with and
  without its key origin. The server was asked about each script once, the scan counted each writing,
  and `bmk plan --accept-partial-history` refused. The scan now counts the distinct scripts too, and
  writes their number in the report (`distinct_scripts`, in its schema) only when the inputs' numbers,
  as the plan counts them, give another one: elsewhere the report is as before. An output that an
  `addr()` or a list names is attributed to the descriptor that derives it, the plan takes the writing
  that names the key's origin, and it takes a chain of a file as the destination with a list among the
  scan's inputs (`crates/bmk-cli/tests/fix4_two_ways.rs`).
* **The Passport's file is named as what it is.** The warning on the multisig sections of a generic
  JSON export called the Passport's file a Coldcard export; `bmk scan`, `bmk-facts` and the window
  now name the format, "Coldcard's format, which a Passport writes too".
* **A plan refused under a partial history names what it lacks.** When the numbers differ, the refusal
  names first the scan's inputs not given to `bmk plan`, and blames the facts only once all were.
* **The window's "Where do I find it?"** has a line for each signing device of the guide, and the
  file card names their exports (`desktop/dev/fix4-window.test.mjs`, step `desktop`
  of `scripts/ci.sh`).
* **One slow or failed request no longer ends a reading, and a long one says where it is** (found on
  mainnet with the 0.1.3 command line). A request that timed out or failed in passing is made again,
  four times at most, by the Esplora, Electrum and Bitcoin Core readers; `bmk-facts` says on its
  error output every 15 seconds what was answered and what is left, and an Esplora or Electrum
  reading stops after 4 hours (`--time-limit MINUTES`) instead of going on without end. The facts
  written do not change (`crates/bmk-sources/tests/fix4_esplora.rs`).

### Added

* **`bmk plan --xpub`**, repeatable: the extended public keys given to `bmk scan`, read as it reads
  them. A report of a scan of 0.1.3, which read a key as the four types whatever its origin, keeps
  its four ([docs/MIGRATING.md](docs/MIGRATING.md)).
* **`bmk scan` writes each descriptor it read**, whole with its checksum (`read:`), and each chain of a
  `<0;1>` one (`receive chain:`, `change chain:`): a device's export shows neither its keys nor its
  descriptors, and the destination is one of them. The report does not change.
* **The NGRAVE ZERO among the signers** (`--signer ngrave-zero`, the eleventh). It reads the kit's
  PSBT in NGRAVE's signing request (`ur:sign-request`, NBCR-2023-003), a camera and no file, and
  answers with a signing response (`ur:sign-response`) holding the signed PSBT or the transaction,
  which `bmk finalize` reads as any answer. The request names the kit as its origin and takes its
  identifier from the PSBT's SHA-256, so the same PSBT is the same request. Built from NGRAVE's
  published specification and libraries (MIT): no emulator of the ZERO is published, and it has not
  been tried on the device. `scripts/fix4-ngrave.test.mjs` holds the kit's codes to NGRAVE's own
  libraries, installed for it alone (`npm install --prefix scripts/ngrave-reference`); without them
  it is skipped and says so.
* **NGRAVE's account codes, read as their Bitcoin accounts**: `ur:detailed-account` and
  `ur:portfolio`, the other coins of a portfolio passed over, with the bounds and the fountain parts
  of `ur:crypto-account`, in `--descriptor-file`, the API and the window. An account needs its master
  fingerprint, from the key's origin, the coin or the portfolio's metadata; without it the code is
  refused, since the ZERO would find no key of its own to sign with.

### The library

`bmk-core` does not change, and `bmk-inputs` and `bmk-scan` only add to their interfaces:
code written for 0.1.3 builds unchanged ([docs/API-STABILITY.md](docs/API-STABILITY.md); no public
type is added). What they answer changes:

* `bmk-inputs`: `xpub::parse_xpub_every_type`, and in `ur_account` the functions `is_account_code`,
  `account_code_descriptors` and `parse_account_code`, which read NGRAVE's codes too and which
  `descriptors::parse_descriptor_file_noting` uses. `xpub::parse_xpub` reads a key whose origin's
  purpose names a script type as that type only; `parse_xpub_every_type` reads it as 0.1.3 did. The
  `crypto_account` functions of 0.1.3 read a children path's depth and rebuild a code from its mixed
  parts. `descriptors::parse_descriptor_file` and `parse_descriptor_file_noting` pass over a
  descriptor that only writes again what others of the file write.
* `bmk-scan`: the warning on the multisig sections of a generic JSON export names its format, so a
  report of such a file changes by that text. `scripts_counted_by_inputs`, and the report's
  `distinct_scripts`, written only for a script written two ways. An output also named by `addr()`,
  `raw()`, `rawtr()` or an address list has as its `source` the descriptor that can spend it.

The other crates make no promise yet; what to change in code that uses them:

* `bmk-psbt`: `Signer` has an eleventh variant, `NgraveZero` (`ngrave-zero`), and `Signer::ALL` holds
  eleven; `QrPreference` has `UrSignRequest`. Neither enum is `#[non_exhaustive]`: a `match` that
  names every variant no longer compiles until it names these.
* `bmk-transport`: `sign_request_cbor`, `sign_request_encode`, `sign_request_id` and
  `SIGN_REQUEST_ORIGIN`; `UrDecoder::for_answers` reads a `sign-response` too, and its refusal of
  another UR type names it.
* `bmk-ops`: `scan::descriptors_read` and `scan::DescriptorRead`; `migrate::partial_freshness` takes
  the facts' text after the facts, and the descriptors given as `bmk_inputs::descriptors::SingleDescriptor`
  instead of `SingleForm`; `bmk psbt` writes a `sign-request` for the NGRAVE ZERO.
* `bmk-plan`, `bmk-finalize` and `bmk-custody`: no change.
* `bmk-api`, not published: its `psbt` method takes `ngrave-zero` ([docs/API.md](docs/API.md)).

### Documentation

* **A section of the guide for each signing device**
  ([docs/guide/find-your-public-data.md](docs/guide/find-your-public-data.md)), in the order the app
  lists them: Coldcard, Keystone 3 Pro, Passport, Jade, SeedSigner, Krux, each read in its maker's
  source at the firmware the run used, with its menus, the export to take and the one not to, how to
  give it to the app and to the command line, its `--signer`, and what it shows on signing a
  migration to its own wallet ("Consolidating", "Self-Send", "Full Spend!", "Path mismatch"); then
  the NGRAVE ZERO, from NGRAVE's support page and published format. Each says it was checked on
  Bitcoin's main network without the device, not yet on the device itself.
* **[docs/MIGRATING.md](docs/MIGRATING.md)**: a wallet given as a device's file or code, one file
  per code, or as extended public keys with their origins, the destination being a chain `bmk scan`
  writes; the reference of `bmk` follows (`bmk scan --xpub`, `bmk plan --xpub`, `--descriptor-file`,
  `--destination`).
* **Eleven signers** in the README, the threat model, the questions, the custodian's mode (its
  picture of the signers taken again with eleven) and the API's reference; the matrix's page names
  the NGRAVE ZERO among the signers it did not try. The picture of a refused secret in "Migrate a
  wallet" is taken again: the file card's hint shows whole, as the window shows it since 0.1.3.

### The site

* **The pictures of the download page say where they come from**: the last migration of the matrix on
  the main network, made with the app 0.1.3, linked, then the proof's sentence, in the 16 languages.
  The second one, the transaction to sign, is taken again on the window of 0.1.4 from the same
  migration's files: its row of signers shows the NGRAVE ZERO.
* **For custodians**: "eleven signers", and the picture of the signers shows them.

## 0.1.3 (2026-12-14)

The answers to the third security audit, made on 2026-12-14 on the code of 0.1.2: of its 208
verdicts, each held by a test, 63 found a defect, two of them critical (the command line repeated a
recovery phrase or a private key it did not recognise); 62 are fixed here, with the defects their
fixes found on the way. Locker Vault joins the signers, and the kit reads an account's
`ur:crypto-account` code as its descriptors. Also in this release: the two defects the proof on the
main network found, that proof in the guide, `SHA256SUMS` signed with two keys, and a site with a
header, the chain's figures and a page for custodians. Release notes:
[docs/release-notes-0.1.3.md](docs/release-notes-0.1.3.md).

### Security

The third security audit read 0.1.2, with the two fixes of the proof on the main network (under
Fixed, below), in six areas: where the coins go, what a server says, the classification and the
secrets, the decoders and the custodian's mode, the window, and the release. It gave 208 verdicts,
each held by a test committed with it: 145 properties held, and 63 defects were found, 2 critical,
16 high, 23 medium and 22 low. 62 are fixed in this release, each held by the audit's own test
(`audit3_*.rs`, `audit3-*.test.mjs`) and by tests of its fix in five classes (`fix3_*.rs`,
`fix3-*.test.mjs`); the release's own are under Release, below. The last one, low, is not in the
code: `main` and the release tags are not protected on GitHub yet, and their two rulesets are set
once the release is published.

* **Secrets.**
  * **The command line repeated a secret it did not recognise** (critical, twice). `bmk` wrote back,
    on its error output, a text it could not use: a recovery phrase of the French, Spanish, Italian,
    Japanese, Korean or Chinese word lists, a private key of 64 hexadecimal digits, a mini key or an
    old Electrum seed, given as a path, as an option's value or as an argument (the audit counted 49
    repetitions of phrases and 19 of keys), where the threat model said that no secret is repeated.
    The API, the WebAssembly module and the window repeated none. Now a path `bmk` cannot open, read
    or write is named by its option and its rank, and a command line it cannot read is answered with
    the kind of the fault, the option, the position of the argument and the usage: never the text
    given, nor the parser's own message, whether or not it looks like a secret.
  * **The phrases of the ten BIP 39 word lists are named** (high). Of 22 phrases of each list, the
    kit named 7 French, 7 Spanish, 12 Italian and no Japanese, Korean or Chinese one: an accented
    letter cut a word, and a word was 3 to 8 letters of the Latin alphabet. The page and the window
    answered "not a Bitcoin address", and the page kept the phrase in its field. A word is now 3 to
    12 letters of a script with case, accents composed or decomposed, 1 to 12 letters of Japanese or
    Korean, or one Chinese character, and twelve in a row are a phrase wherever one is looked for:
    the command line, the API, the WebAssembly module, the page and the window. An old Electrum seed
    with a word of 9 to 12 letters is named too (medium), and the page keeps no refused text of more
    than one word in its field.
  * **A Taproot address is no longer taken for a phrase** (high, on the page too). The digits of a
    bech32 address cut it into runs of letters: 4 in 300,000 valid Taproot addresses read as twelve
    words, and the list or the descriptor holding one was refused, so its coins could be neither
    checked nor moved. Letters and digits together (an address, a key, a hash) are never read as
    words now.
  * **A private key on a comment line of an address list is refused** (high): the list skipped its
    comment lines before looking for keys, and was read. Every line is checked now, comments
    included, and the refusal names the line. A Casascius mini key, and a private key of 64
    hexadecimal digits where an address or an extended key is expected, are named as private key
    material (medium): both were taken for an address to correct. 64 digits in a descriptor stay a
    public key.
  * **The page finds the coins of an address pasted in capitals** (high): it looked the address up
    by the text typed, and said "No coins on it now." for an address in capitals, as QR codes write
    it, beside a report that listed its coins; it keeps a bech32 address in lowercase now. It listed
    at most eight unspent outputs per address, without saying so (medium): it lists every confirmed
    one now, only the funding transactions it reads staying eight. An address list saved with a byte
    order mark is read (low).
  * **A key that an unspent output shows raises the other outputs of that key** (medium). Under
    complete facts written by another tool, the P2PKH, P2WPKH and P2SH-P2WPKH outputs of a key that
    an unspent P2PK or bare multisig output shows came out `EXPOSED_ON_SPEND`, beside that output at
    `EXPOSED_AT_REST`: a key counted as published only by a transaction the facts list. The keys the
    script of each unspent output shows (P2PK, bare multisig, a P2TR output key) now count as
    published at its height, whether or not its transaction is listed. The kit's own sources list
    those transactions or read every block, so their facts gave the right levels already.
* **Where the coins go.**
  * **The new addresses stay within the wallet's gap** (high). Read through a server, the app's way,
    the first new address came after the highest index any chain of the wallet used: a Taproot
    account of 26 addresses moved to a SegWit account never used was paid at its indexes 26 to 51,
    past the 20 unused addresses a wallet looks through, so the wallet, and a restore of its seed,
    showed nothing of coins that were still the person's. The new addresses now follow the last
    index the destination's own chain used, under a partial history as under a complete one, and
    pass any index a descriptor of the wallet with the same keys used; a destination whose first new
    address would come after 20 unused ones or more is refused.
  * **A plan made while another waits pays another address** (medium). The facts counted confirmed
    history only, so an address that a migration still waiting in the mempool paid stayed new, and a
    second plan to the same account paid it again. The sources now name the wallet's unused
    addresses that a waiting transaction pays (`mempool_pays`), the plan counts them as used, but
    for those of a transaction it replaces, and a plan from facts that say nothing of the mempool
    says so.
  * **A destination off its account's chains is refused** (medium): `wpkh([fp/84h/1h/0h]tpub/*)` or
    `.../7/*` was taken, and the plan paid where no wallet derives. A single-key destination whose
    origin names the purpose 44, 49, 84 or 86 must be on its account's receive or change chain; the
    refusal names the path given and the one to give.
  * **A small output left behind is named** (medium). An output of 10,000 sats or less stays while
    the others of its address move: the plan's transaction then shows the address's key, the small
    output became `EXPOSED_AT_REST` without a word, and the check after failed for good. The plan
    names it when its key was not on the chain yet, and the check after takes that level for it,
    under a check of its own, and never counts it as a deposit.
  * **Transactions are cut before 2,500 signature operations** (medium): the plan cut by weight
    only, and 834 bare multisig outputs made one transaction that Bitcoin Core 32.1 refuses
    (`bad-txns-nonstandard-inputs`). Transactions are cut at 2,500 legacy signature operations too,
    counted as Core counts them, and a script whose outputs alone pass that limit is refused by
    name.
  * **A raise of the fee is promised only when Bitcoin Core takes it** (low): the plan said it
    replaced the waiting transaction at any higher rate, and Core refuses one made at the next rate
    up (380 sats of fee against 378: "insufficient fee"). When the facts give the waiting
    transaction's fee and size (`fee_sats` and `vsize`), the plan says that it replaces it only when
    it pays what Core asks of a replacement, and otherwise names the rate that would; without them,
    it gives the rule. The window says the kit's verdict.
  * **A tip no chain has reached is refused** (low): the plan's lock time is the facts' tip, and a
    tip of 400,000,000 gave a plan, without a word, whose transaction no node relays before that
    block. On the main network a tip beyond twice the blocks of ten minutes since the genesis block,
    by the machine's clock, is refused before any plan.
* **What a server says.**
  * **Fulcrum and ElectrumX are read** (high): the Electrum source sent `server.version` twice,
    which Fulcrum 2.1.3 and ElectrumX 1.20.0 refuse ("server.version already sent"), so a reading
    from them failed before any script, though the help named Fulcrum. It is sent once per
    connection, its answer kept.
  * **A block without proof of work is refused** (high, twice). On the main network a block whose
    header carried no work was accepted: a server could add ten bitcoins never received to the
    facts, "checked by Merkle proof", or keep a broadcast for itself and make up six blocks, and the
    window said "The migration is complete", where the threat model said such a lie is caught at the
    check after. Every header the kit relies on there must now carry work above a floor pinned in
    the kit: the target of the retarget period that starts at block 979,776, at most four times
    easier per retarget after it and never more than sixteen times. A block listed from that
    checkpoint on counts only with the five blocks above it linked to it; the tip must be at or
    above the checkpoint, its height read from its first transaction (BIP 34) under a Merkle proof;
    and a transaction placed in a block its lock time keeps it out of is refused. On every network
    the tip must be the block the server's chain holds at that height (medium): the plan's lock time
    is no longer the server's word, where a tip of 2,000,000 was taken. The window's consent screen
    says what is checked, and that a server with mining hardware could still make up a block.
  * **A block that arrives during the reading no longer fails it** (medium): the reading failed
    ("the tip moved during the scan; run again") even when that block held nothing of the wallet,
    three slow readings in four in the audit. Whatever arrives above the first tip is left out, and
    only a chain changed at or below that tip fails the reading.
* **The window.**
  * **A fee rate typed with a comma is no longer planned at another rate** (high). In the macOS app
    under an English system, the web view dropped the comma of a number field: "0,15" was planned at
    15 sat/vB and "1,5" at 15, only the fee cap bounding the loss. The custodian's plan form did the
    same (medium), and under the engine of Windows' web view the mouse wheel changed the rate under
    the pointer (medium). The rate fields are text now, read as typed: a comma or a point as the
    decimal separator, three decimals at most, a whole number with a leading zero refused by name;
    the wheel and the arrow keys leave them alone.
  * **A server's words are no longer the window's sentence** (medium): the first 200 characters of a
    server's error went into the window's alert, links and instructions included, where a server
    could write what it wanted a person to do. The sentence says the status now, and the server's
    own words, bounded and with no markup, are folded apart under "What the server said". A 429 page
    of mempool.space no longer pours its HTML into the sentence (low); a transaction a block already
    holds, sent again, is "Already in a block" and leads to the check after, no longer a refusal
    (low); a 2xx answer other than 200 that carries the txid is taken (low).
  * **After a first confirmation, Raise the fee reaches "complete"** (medium): on a plan of two
    transactions whose first had confirmed, Raise the fee made the whole plan again, its spent coins
    included, and the last step said "Not complete yet" for good. It plans again only what still
    waits, from the chain read last, and the check after holds each transaction to whichever of its
    versions arrived.
  * **Closing the window no longer loses the migration** (medium): after a transaction was sent,
    nothing survived the window, so the arrival could no longer be checked nor the fee raised. The
    migration is kept, public data only, from the first transaction sent until its check after says
    complete; the first page then offers to check its arrival or to forget it, and nothing else
    erases it.
  * A double click on "Yes, send it" sent the transaction twice (low): it sends once. The last
    screen named the number of confirmations in the field, not the one the check was made with
    (low): it names the check's.
* **The custodian's mode, the local API and the decoders.**
  * **The gate holds the fee rate each transaction pays** (high): it held the policy's highest rate
    to the rate the plan states, which nothing tied to the transaction, so a plan stating 2 sat/vB
    and paying 1,002 passed a policy of 50, its fee bounded only by the policy's fee per
    transaction. Each transaction's fee over the most it can weigh once signed is held to the limit
    now, and the rate stated too.
  * **The audit log has one writer at a time** (medium, twice): its writers read and appended
    without a lock, so two servers on one log wrote two lines numbered 0, each call answered ok, and
    the export refused for good. Every program of the kit that appends to it (`bmk`, `bmk-custody`,
    `bmk-api`, the window) now holds an exclusive lock on the file from its reading to its append,
    the line's time read under it.
  * **A call that stops on a defect gives its place back** (medium, twice): a log line without its
    `event` member made the log's check panic, and the call kept its place among the server's 32
    until the server answered no one, its owner included. Each member of a line is read by its name,
    a missing one named as a fault of its line, and a call that stops on a defect answers -32603 and
    gives its place back.
  * **The UR decoder's memory is bounded** (medium): mixed frames none of whose fragments was known
    were kept twice and without bound (66.9 MB for 2,000 frames), and each frame then took longer
    (1.65 s after 1,500 frames it could not use; low). The mixed frames kept now weigh at most four
    times the message announced (4 MiB at least), each combining at most 1,024 fragments not yet
    known, and nothing is computed once the message is complete.
  * The low ones. A policy that wrote a member twice was read with its last value: it is refused. A
    CSV field that started with a tab or a carriage return, or held a semicolon, could start a
    formula in a spreadsheet: each start of a formula takes an apostrophe, white space before it
    too, and a field with a comma, a semicolon, a tab, a quote or a line break is quoted. The audit
    log was made readable by the machine's other users, its check took time growing faster than its
    size (5.2 s for 16,000 empty lines), and the line after the largest sequence number panicked:
    the log is its owner's only, checked in time linear in its size, and that line is refused. An
    export cut short left a truncated file where a whole one was: it is written beside, then renamed
    over it, as `bmk`'s report, PDF, plan, PSBTs and transaction now are. A plan stating an input
    above 21 million bitcoin was read: such an amount, any sum above it and an output index past
    2^32, which was cut, are refused, and `bmk finalize` adds amounts with a check. The release
    build did not check integer overflows: it does, and so does the WebAssembly module's.

Fixing them found more, fixed in this release too:

* **No program of the kit makes a file of a name that looks like a secret.** `bmk --out <phrase>`
  made a file of that name. A path to write, one of whose parts looks like private key material or a
  recovery phrase, is refused now, before anything is read or written, named by its option: `bmk`'s
  `--out`, `--out-dir` and `--log`, `bmk-custody`'s `--approvals`, `--log`, `--out-json` and
  `--out-csv`, and `bmk-api`'s and `bmk-facts`'s own paths.
* **No unknown name repeated.** `bmk-api` answered an unknown method or parameter with the name
  sent, and `bmk-custody` and `bmk-facts` repeated an option they did not know: the API answers with
  the names it has, and the three programs name an argument they cannot use by its position.
* **Keys in pieces.** A BIP 38 encrypted key (`6P...`), whole or cut, and an extended private key
  cut by a line break or spaces were not named: they are now, when the pieces joined make a key
  whose checksum holds, by every parser, the page and the window.
* **The page's tip.** The address-check page failed its reading when a block arrived meanwhile, and
  checked no header's work. It checks the tip as the kit's sources do (the block the server holds at
  its height; on the main network the header's work, from the same checkpoint and floor, and the
  first transaction's height under a Merkle proof), and a block on top changes nothing unless it
  touches an address read. The transactions it lists remain the server's word.
* **A JSON member written twice.** A plan, a report, the facts, a BIP 329 label line or an approval
  that wrote a member twice was read with its last value, where a person reads the first: each is
  refused now, at the line of the second, as a policy is.
* **A clock set back.** A writer of the audit log appended a line whose time was before the last
  one's, which breaks the log for good: it is refused, and nothing is written. After a line written
  by a clock set ahead, a new log is started; the old one still verifies.
* **The file `bmk-facts` writes beside its output.** Two outputs of the same stem shared it, and a
  file of the user's named `<stem>.tmp` was overwritten: each write makes a file of its own, new,
  removed if the write fails.
* **A destination that shares keys with the wallet.** Under a complete history, a destination with
  the keys of a used descriptor of the wallet (`wpkh(X/0/*)` beside `tr(X/0/*)`) was paid at index
  0, whose key is the internal key of a Taproot output already on the chain: such indexes are passed
  over now.
* **Electrum and the mempool.** `bmk-facts light` dropped the waiting entries of a script's history:
  they now name the outputs a waiting transaction spends (`mempool_spends`, written for an Esplora
  server only before) and the unused addresses it pays.
* **The window.** An address list whose comment held twelve ordinary words was refused as a phrase:
  comments are prose, as the kit's parsers read them, and a private key is still refused anywhere. A
  click after a transaction was sent (another address, another speed, Make the plan) erased the plan
  sent and the migration kept, and a plan made again spent the same coins: the form is frozen once a
  transaction is sent, and Raise the fee makes the plan again. The files of the steps after a change
  are cleared with them, and a field changed after the plan is named on the plan and before the
  signer.
  Amounts are written 50 000 sats, a narrow space between the groups of digits, never a comma or a
  point that could be read as a decimal one. The plan shows the block its transactions are locked
  to, and the server's tip is read again just before sending: a transaction locked above it is not
  sent, and both blocks are named. A refused broadcast is titled "Not sent" (it said "Not read"), no
  call starts while another runs, Raise the fee is no longer offered once the migration is complete,
  and the window's release build checks integer overflows too.

### Fixed

Both found by the proof on the main network of 2026-12-13, each with its test in the five classes:

* **The app reads mempool.space's fee estimates.** mempool.space answers `GET /api/fee-estimates`,
  which it calls deprecated, with the status 203 (Non-Authoritative Information) and the estimates in
  the body. Version 0.1.2 took a 200 only: on mempool.space the Plan step said "No estimate from the
  server" and proposed its fallback rate. A 203 is now read like a 200 for that path, and for no other
  (`crates/bmk-sources/tests/fee_estimates.rs`).
* **No false alarm while the migration's transaction waits.** The check after (`bmk after`, the app's
  After step) listed the plan's own inputs, still there while the transaction waited for a block, as
  deposits: "Paid to a migrated address ... move it too", which could send a person to move the same
  coins again. They are no longer deposits; the check "a spent output is gone" says that they are
  still there, and a real payment to a migrated address is still alerted
  (`crates/bmk-plan/tests/plan.rs`). The migration vectors are unchanged.


Found by the matrix on the main network, before this release
([docs/guide/mainnet-matrix.md](docs/guide/mainnet-matrix.md)), each with its tests in the five
classes:

* **`bmk finalize` names the file it cannot open**: a PSBT given with `--psbt` was called "the
  answer" (`crates/bmk-cli/tests/fix3_matrix_finalize_names.rs`).
* **A wallet given as one `<0;1>` descriptor migrates to its own receive chain** under a partial
  history, as the guide said: the chain was refused as "not one the report's scan derived", then the
  history as partial, the scan counting the receive chain twice.
* **Under `--policy`, `bmk psbt` and `bmk finalize` print every check** of the custodian's gate, held
  or not, as `bmk-custody check` does; they printed the failed ones and the quorums only.
* **`bmk plan` takes `--descriptor-file`**, read as `bmk scan` reads it (Locker Vault's
  `ur:crypto-account` code, a wallet's export).
* **The advice to send a transaction works on mempool.space**: `bmk finalize` now advises posting
  the hex alone, without the line break that ends `tx.hex`, which mempool.space refuses.
* **"Nothing to move" says when every exposed output stays for being small**, and names
  `--include-small` (the window, its tick box); it said that no output was exposed.
* **A plan per BIP 329 label needs the labels**: reopened, the window kept the box ticked but not the
  labels (not public data, never kept), and the plan made again put each address in its own
  transaction without a word. The window, and the custodian's form, now refuse to plan per label
  without them.
* **The rest of a plan is not a raise**: when nothing that waits was sent, step 7 offers **Plan what
  was not sent**, at any rate; **Raise the fee** names only the transactions sent and refuses a rate
  that does not beat theirs. Its banner announced a raise while the plan replaced nothing.
* **The window's texts**: the new addresses in the plural; the fee's share from 10%; under the small
  outputs' box, that each keeps its own new address and pays its own fee; a reopened migration's
  sent transaction shown as sent, its steps marked done; a signer's finalized answer (Bitcoin Core's
  default) told once, as information, not as a warning for each input; **Choose another server** on
  step 7 when the check after cannot read.
* **A server that refuses for load**: the window says to try again later, with up to 300 characters
  of the server's words (it cut them at 80, before the limit they gave); the Esplora source reads
  `Retry-After`, waits what it asks up to a minute or stops at once and says the wait, and spaces
  its next requests after a refusal. A tip the server names and then cannot find is asked again, and
  the window offers **Try again** (`crates/bmk-sources/tests/fix3_m2_server.rs`,
  `desktop/src-tauri/tests/fix3_m2_busy.rs`, `desktop/dev/fix3-m2.test.mjs`).
* **A plan made again leaves the migration's own outputs**: read through a server, the outputs a
  migration has just paid are `UNDETERMINED` like the others, and a plan made again (the rest of a
  plan, a raise) moved them once more. `bmk plan --earlier-plan` (the API's `earlier_plans`; the
  window gives its own) takes the migration's earlier plans, and the outputs they paid stay, kept as
  `paid_by_this_migration`.
* **The check after holds the versions of a plan**: `bmk after --earlier-plan` (the API's
  `earlier_plans`) says complete when each transaction arrived in one of its versions, as the window
  did; and a planned output whose inputs another transaction spent says that it will not arrive,
  where it read "0 confirmation(s), 6 asked" (`crates/bmk-cli/tests/fix3_m5.rs`,
  `desktop/dev/fix3-m5.test.mjs`).
* **`bmk plan --keep-undetermined`**: on a partial history, the command line can keep the Not known
  outputs, as the local API's `keep_undetermined` and the window by default do, and move only those
  whose key the chain shows; without it, the plan is the same as before
  (`crates/bmk-cli/tests/fix3_keep_undetermined.rs`).
* **A reading slowed for good by one refusal**: after a refusal for load, the Esplora source spaced
  every following request by a second until the end of the reading (eleven minutes for 239
  requests); the spacing now ends after 30 answers without a refusal
  (`crates/bmk-sources/tests/fix3_m6_reading.rs`). The sources' summaries agree in number ("1
  unspent output").

### Added

* **Locker Vault among the signers** (`--signer locker-vault`, the tenth). It reads the kit's PSBT,
  version 0, as the parts of a UR `crypto-psbt` code shown to its camera (Sign, then Start QR
  Scanner), never a file, on Bitcoin's main network only, for the accounts `m/84h/0h/0h` (P2WPKH)
  and `m/86h/0h/0h` (P2TR) of its recovery phrase: the first address of each by its address alone,
  the others of their receive and change chains, up to index 999, by the derivation the kit's PSBT
  gives. It gives back the whole PSBT with its signatures added, never finalized, which
  `bmk finalize` holds to the plan as any answer. Its format is the one its code reads (not published,
  read on 2026-12-14): the kit's PSBT needed no change, and an answer its code made from one is
  among the tests (`crates/bmk-ops/tests/fix3_vault_signer.rs`); like the hardware signers, it has
  not been tried on the device itself. The command line, the API, the window, the guide and the page
  for custodians list ten signers ([docs/MIGRATING.md](docs/MIGRATING.md)).
* **An account's `ur:crypto-account` code, read as its descriptors** (BCR-2020-015; Locker Vault
  shows one on its "Bitcoin watch-only" screen): its parts, one per line, give the account's receive
  and change addresses, in `--descriptor-file` (`bmk`, `bmk-facts`), the API's `descriptor_files`
  and the window's Wallet step, pasted or opened as a file. Each part's checksum and the message's
  are checked, a private key in it is refused as a secret, an account of another network names the
  network to choose, and no refusal repeats the code
  ([docs/guide/find-your-public-data.md](docs/guide/find-your-public-data.md)).
* **What waits in the mempool, in the facts**: `mempool_pays`, the wallet's unused addresses a
  waiting transaction pays, and in `mempool_spends` the waiting transaction's fee and virtual size
  (`fee_sats`, `vsize`) when it spends the wallet's outputs only; `bmk-facts esplora` and `light`
  write them, and they are never evidence ([docs/FACTS-FORMAT.md](docs/FACTS-FORMAT.md)). The plan
  counts the first as used addresses and reads the second to say whether it replaces a waiting
  transaction (Security, above).
* **The work of the main network's headers**, checked by the kit's sources and by the address-check
  page against a floor from a checkpoint pinned in the kit, block 979,776 (`bmk_sources::work`),
  with the tip's height read from its first transaction (Security, above).
* **In the window**: the migration kept, public data only, until its check after says complete; the
  plan's lock time on screen, and the server's tip read again before sending; a notice when a field
  changes after the plan (Security, above).

### The library

`bmk-core` and `bmk-inputs` only add, and `bmk-scan` does not change but for a comment: code written
for 0.1.2 builds unchanged ([docs/API-STABILITY.md](docs/API-STABILITY.md); no public type is
added). What they answer changes:

* `bmk-core`: `FactsCounts` (`#[non_exhaustive]`) counts `mempool_pays`; `parse_facts` reads
  `mempool_pays` and the `fee_sats` and `vsize` of `mempool_spends`, and counts as published, at its
  height, each key the script of an unspent output shows (P2PK, bare multisig, a P2TR output key),
  so a level can rise for facts that list such an output without its transaction. A parser of 0.1.2,
  which refuses unknown members, refuses facts that carry the new ones.
* `bmk-inputs`: `secrets::is_hex_key`, `secrets::HEX_KEY_REFUSAL`, `secrets::holds_key_in_pieces`,
  `secrets::path_holds_secret`, and the module `ur_account` (`is_crypto_account`,
  `crypto_account_descriptors`, `parse_crypto_account`), which
  `descriptors::parse_descriptor_file_noting` uses. The functions of 0.1.2 keep their signatures and
  name more as secrets (the phrases of the ten BIP 39 lists, a mini key, a BIP 38 key, a key cut in
  pieces) and no address; the parsers answer 64 hexadecimal digits, where a key cannot stand, with
  `HEX_KEY_REFUSAL` instead of "not a valid Bitcoin address"; an address list refuses a private key
  on a comment line and reads a byte order mark.

The other crates make no promise yet; what to change in code that uses them:

* `bmk-psbt`: `Signer` has a tenth variant, `LockerVault` (`locker-vault`), and `Signer::ALL` holds
  ten. `Signer` is not `#[non_exhaustive]`: a `match` that names every signer no longer compiles
  until it names this one.
* `bmk-plan`: `MAX_STANDARD_LEGACY_SIGOPS` (2,500); `Warning::CutBySignatureOperations`
  (`cut_by_signature_operations` in a plan's `warnings`) and
  `PlanError::TooManySignatureOperations`, in enums that are `#[non_exhaustive]`; the check after
  takes `EXPOSED_AT_REST` for a small output kept on an address the plan spends, under a check of
  its own, and never counts a kept output as a deposit. `PlanError::OnlySmallOutputs`, in a
  `#[non_exhaustive]` enum; `KeptReason::PaidByThisMigration` (`paid_by_this_migration`), in an enum
  that is not: a `match` that names every reason no longer compiles until it names this one.
* `bmk-ops`: `migrate::GAP_LIMIT`, `migrate::INCREMENTAL_RELAY_SAT_KVB`,
  `migrate::replacement_minimum`, `migrate::after_versions` and `path_holds_secret`;
  `PlanRequest::earlier_plans`, a new public field, so a literal of `PlanRequest` needs it
  (`earlier_plans: &[]` for a first plan); new refusals (a destination off its
  account's chains or past the gap limit, a main-network tip beyond the clock, a JSON text that
  writes a member twice, a plan whose amounts pass 21 million bitcoin) and new texts in
  `PlanResult::warnings`.
* `bmk-custody`: `member_written_twice`; `log::next_line` refuses a time before the last line's; the
  crate depends on `bmk-inputs`.
* `bmk-transport` and `bmk-finalize`: no change of their API (the UR decoder's bound, the fee's sum
  checked).
* `bmk-api`, not published: `INTERNAL_ERROR`, `Slots`, `Slot` and `local::call_at` (`local::call`
  keeps its signature). Its JSON-RPC interface answers -32603 for a call that stops on a defect, and
  an unknown method or parameter with the names it has ([docs/API.md](docs/API.md)).
* `bmk-sources`, not published: the module `work`, `script_scan::check_tip`, `ScriptIndex::coinbase`
  (with a default), a `network` parameter of `script_scan::scan`, and `Electrum::software()`, which
  takes `&self` and returns `&str`; `History::waiting`, `WalletScript::chain` and
  `Scanned::mempool_pays` are new public fields, so a literal of these structs needs them.
* The WebAssembly module (`wasm/pkg/`) is built again: the secret rules of `bmk-inputs`, the facts
  parser's new members and the release profile's overflow checks.

### Documentation

* **The proof on the main network**
  ([docs/guide/mainnet-proof.md](docs/guide/mainnet-proof.md)): a real output of 32,445 sats on a
  Taproot address moved with the app 0.1.2 to a fresh SegWit address of the same wallet, read through
  mempool.space, signed by an offline Bitcoin Core wallet, the fee raised once; every screen, every
  transaction, and every file in [examples/mainnet-proof-2026-12](examples/mainnet-proof-2026-12),
  made again byte for byte by the command line of the release 0.1.2.
  `crates/bmk-cli/tests/mainnet_proof.rs` replays it with the source: the PSBTs and the transactions
  byte for byte, the reports but for the version they name and its digest, the plans but for the new
  address, index 0 of the same SegWit receive path where 0.1.2 took index 1 (the new addresses follow
  the destination's own chain, Security above). Its pictures replace the testnet4 ones in "Migrate a
  wallet".
* **The matrix on the main network**
  ([docs/guide/mainnet-matrix.md](docs/guide/mainnet-matrix.md)): before this release, 0.1.3 moved
  real bitcoin by other paths than the proof's: legacy, nested SegWit, SegWit and 21 small Taproot
  outputs, a 2-of-3 multisig, a Locker Vault account; mempool.space, blockstream.info and a public
  Electrum server; the local API and the command line, the window, the custodian's mode; Bitcoin
  Core wallets and Locker Vault. Every public file is in
  [examples/mainnet-matrix-2026-12](examples/mainnet-matrix-2026-12), replayed offline by
  `crates/bmk-cli/tests/mainnet_matrix.rs`.

### Release

* **`SHA256SUMS` signed with two keys.** The maintainer's two minisign keys are in
  [keys/](keys/README.md): Ed25519 `9B21A5EE7AD201FF` (`keys/minisign.pub`) and SLH-DSA, hash-based
  signatures, `3122616FB16070E1` (`keys/minisign2.pub`). `scripts/sign-sums.mjs` signs a release's
  `SHA256SUMS` with both, `SHA256SUMS.minisig` in minisign's legacy format, which every minisign
  reads, and `SHA256SUMS.minisig2`, which minisign 2.0 and later read; it checks each against its
  key, the classic one once more as minisign 0.11 does, and attaches both or neither, with the
  trusted comment `btc-migration-kit X.Y.Z SHA256SUMS, signed by the maintainer`. minisign asks for
  each password; the script never sees one. 0.1.2 is the first release signed (by hand, in that
  form). The release workflow takes both signatures off when it writes the sums again.
* **Ready for SignPath Foundation's conditions** ([docs/RELEASING.md](docs/RELEASING.md), "SignPath
  Foundation readiness", criterion by criterion, with what remains):
  * a privacy policy, [PRIVACY.md](PRIVACY.md), each statement checked against the code by
    `scripts/signpath-readiness.test.mjs`, linked from the README and the code signing policy;
  * the Windows installer shows the licence and the privacy policy before it installs anything
    (`desktop/src-tauri/tauri.windows.conf.json`, its text written by `scripts/installer-text.mjs`);
    the macOS and Linux bundles do not change;
  * a Windows version resource in `bmk.exe`, `bmk-facts.exe`, `bmk-custody.exe` and `bmk-api.exe`
    (product name, version, publisher, description), written by each crate's build script for a
    Windows target linked by link.exe, with no crate and no tool added, byte for byte what LLVM's
    resource compiler gives; the release reads it back before signing, so SignPath can sign the
    command line too;
  * [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md), the crates of each program with their
    licences, written from the lock files by `scripts/third-party.mjs` and checked in the CI;
  * SignPath's pipeline policy for GitHub
    ([.signpath/policies/btc-migration-kit/release-signing.yml](.signpath/policies/btc-migration-kit/release-signing.yml),
    its names to replace with SignPath's), and the two GitHub rulesets to set on `main` and the
    tags `v*`.
* **The builds hold no secret and no token that writes** (the third security audit, high). In 0.1.2,
  `.github/workflows/release.yml` compiled the command line and the window, with the build scripts
  and procedural macros of every crate, in jobs whose token could write the repository and whose
  later steps receive the signing secrets; on a runner, a step is no boundary. No signing secret was
  set, but what the notes of 0.1.2 said of the window's build rested on that boundary. The builds
  now run in jobs that read no secret and whose token can only read (`cli-build`, `window-build`,
  `tauri-cli`); the jobs that sign and attach (`cli`, `window`) compile nothing, take from an
  artifact only the plain files they expect, and run Tauri's command line beside the Apple secrets
  only under the SHA-256 the job that built it wrote. `scripts/release-signing.mjs` holds every job
  to this, and refuses the layout of 0.1.2.
* **The tag is checked out by its full name** (medium): given a bare name, `actions/checkout` took a
  branch of that name before the tag, whose files would then have been attested under the tag. The
  four checkouts name `refs/tags/...`.
* **A published release is not built again** (medium): run again on a release signed with both
  keys, as 0.1.2 is, the workflow replaced its eight files, took one signature off and stopped on
  the other. It takes both off a draft, and refuses a published release, by hand or by a tag pushed
  again, before anything is built; [docs/RELEASING.md](docs/RELEASING.md), which said a new run
  takes the signatures off a published release, says so.
* **`THIRD-PARTY-LICENSES.txt` in every file** (low): 7 crates linked into the command line and 58
  into the window ask for their notices in every copy, and the files of 0.1.2 carried the kit's two
  licences only. Each command-line archive, and each bundle of the window as a resource of the app,
  now carries the licence and notice files of every crate compiled in, as each package carries them,
  a text shared by several written once (`scripts/third-party.mjs --licences`).
* **The keys that check the signatures** (high; the documents, medium): the two signatures of
  0.1.2's `SHA256SUMS` were attached while `keys/` held its README only, and five sentences of three
  documents said the key did not exist. The two public keys are in `keys/` (above), and the
  documents name both signatures and how to check each.
* **`SECURITY.md`** (low) counted as a vulnerability any file of a release that a rebuild does not
  give to the byte, while the builds are not proven reproducible: the WebAssembly module rebuilt
  from its tag to other bytes remains one, and the other files are said not proven reproducible yet.
* **The download page** (low) no longer calls its release the first one with downloadable files,
  which 0.1.1 already was, in its sixteen languages.
* **The pictures of the app on the download page** (low) were taken before 0.1.1 and showed words
  the app has replaced since: they are those of a migration on the main network with the window of
  this release (the report, the signer's answer added, the check after, the migration complete with
  at least six confirmations), their captions in the sixteen languages, and the line under them
  names the proof on the main chain it links.
* One finding of the audit is not closed by the code, low: `main` and the tags `v*` are not
  protected on GitHub yet; the two rulesets of [docs/RELEASING.md](docs/RELEASING.md) are set once
  the release is published.

### The site

* **Every page of the site opens with the same header, then with the figures.** The header of
  btcmigrationkit.com holds the kit's mark, then Check (the address check of the home page), Learn,
  Docs (docs.btcmigrationkit.com), For custodians and Download, the main action, the page the
  reader is on marked, then the language button, in the 16 languages; on a phone the five fold into
  a menu that opens from the keyboard without a script, and in Arabic and Hebrew it runs right to
  left. Its icons are Lucide's, embedded in the site. Under it, the home page opens with the exposure counters of the
  whole chain, moved from further down: 7,164,754 BTC behind a key already visible, 35.63% of all
  bitcoins, large, beside the two other levels, the block and its date above them and the method
  and source in a disclosure; every other page (download, articles, 404) opens with a band of the
  same first figure, its share and its block, which leads to that method. Each number is written
  the way its language writes numbers, from `web/data/exposure-census.json` as before; the download
  page's own section of the counters gives way to the band. `web/header.test.mjs` (step `web` of
  `scripts/ci.sh`) holds the header and the figures in five classes; `web/smoke.mjs` lays them out
  in Chrome (one line at 1280 px, folded on a phone, mirrored in Arabic and Hebrew).
* **A page for custodians** (`/custodians/`, in the 16 languages): where a custody team that got a
  mail from the project lands. It sets the problem in the census's figures (7,164,754 BTC, 35.63% of
  all bitcoins, behind a key the chain already shows), then the custodian mode step by step with a
  picture of the app at each of its seven steps (cropped from the window's walk, served as WebP files
  of the site, held to their size and SHA-256), what it holds by design (no wallet key, no
  connection, nothing outside the policy, a log whose alteration is detectable, a local API), what a
  custodian would otherwise build beside what exists, the evidence anyone can check (the four audits
  of 2026-12-13, the public CI, the attested provenance, the code signing policy, the review of BIP
  362 in the owner's exact words, and the proof on the main chain), the offer (a pilot at no cost on a
  test wallet, ended by the audit
  of the migration; a sponsored partnership that stays open source), the way to write to the team,
  who makes the kit, and six questions an institution asks. Its figures are read from their sources
  when the site is built: the tests the CI runs, counted in the repository, the vectors, the crates
  published, the audits' public sentences and tests (`web/custody.mjs`). The proof on the main chain
  ([docs/guide/mainnet-proof.md](docs/guide/mainnet-proof.md)) is linked with its transaction and
  its block, here and under the download page's pictures of the app; the deploy (`pages.yml`) checks
  that its page answers before it builds the site. The header leads to the page beside Download (the header is now 1240 px wide, the
  language button shows its code under 1240 px and the five buttons fold under 1180 px), and the home
  page names it under its counters. `web/custody.test.mjs` (step `web`) holds the page in five
  classes: no client, no certification and no external audit claimed, and the author of BIP 362
  named only in that one sentence. Its evidence opens with the third security audit, of 2026-12-14:
  208 verdicts, each a test; 63 defects found, the 2 critical and the 16 high ones among them all
  fixed in 0.1.3; 3,000 generated wallets, on each of which, as on every transaction Bitcoin Core
  32.1 judged, no sat went anywhere but to the destination or to the fee the plan states. Each figure
  is read from its sentence in [docs/release-notes-0.1.3.md](docs/release-notes-0.1.3.md) when the
  site is built (`web/custody.mjs`, `AUDIT3`); the four audits of 2026-12-13 follow, linked to the
  notes of 0.1.2.
* **Who makes the kit, on the site only.** Under every page's footer, one discreet line names the
  team behind the authors' project, linked to its site, in the 16 languages; the page for
  custodians says who we are, the same project, and names its wallet once. The names are written
  once, in `web/authors.mjs`, the one file that `scripts/repo-checks.mjs` lets name the authors'
  products, in three spellings, never the first word alone: the app, the crates, the command line
  and the documentation stay neutral.
* **The download page checks a file without alarm.** Its notes that the release is not signed and
  not audited give way to a section "Verify your download": the SHA-256 sum of the file, the link
  to `SHA256SUMS` and the three commands, then the provenance GitHub attests for each file, with
  `gh attestation verify`, then the maintainer's two signatures of `SHA256SUMS` (the keys of
  [keys/](keys/README.md), `minisign -Vm SHA256SUMS -p minisign.pub`, both signatures linked); the
  sums are signed, the app itself carries no certificate yet, and the page says neither more nor
  less. The first launch (macOS's Open Anyway and its quarantine command,
  Windows's SmartScreen, Linux) is folded, closed until asked for, in neutral words; trying a small
  amount first stays in the guide.

## 0.1.2 (2026-12-13)

The answers to the three audits of 0.1.1 made on 2026-12-13: a person without a node gets a plan
for a real wallet from a public server, the signers' finalized transactions are read, the app
speaks to an ordinary holder, and the sixteen defects of the second security audit are fixed. Every file of a
release is attested; the files are not signed yet. Release notes:
[docs/release-notes-0.1.2.md](docs/release-notes-0.1.2.md).

### Security

Fixed by the second security audit of 2026-12-13, each with its test (`audit2_*.rs`,
`scripts/audit2.test.mjs`):

* **`bmk finalize` proves a legacy input's amount.** A legacy signature commits to no amount: a plan
  rewritten to understate a legacy input (P2PKH, bare, or P2SH that wraps no segwit script), with a
  PSBT that carried the output alone,
  passed every check, fee cap and the custodian's limits included, and gave the difference to the
  miners. The kit's PSBT must now carry the input's full previous transaction (as `bmk psbt` always
  wrote it), checked against its txid and the plan's amount.
* **A plan whose transaction spends an input it does not list is refused** by every step that reads
  a plan, not only by the custodian's gate.
* **The local API checks the cookie before it reads a body**, compares it in time that does not
  depend on where it differs, and gives each connection 60 seconds for its whole request: a client
  without the cookie could make the server hold 300 MiB per connection, and a connection that sent a
  byte now and then was kept indefinitely.
* **An approver's key is wiped from memory** once `bmk-custody` has used it, with the copies it makes
  (the file's bytes, the key pair of each signature); a key file above 1 KiB is refused unread.
* **The custodian's check repeats nothing of a plan it cannot read**: a destination or a network that
  is not one (a private key or a recovery phrase pasted there) is no longer written back in the
  check's details; the export names the policy's network and refuses a plan for another. A check at
  a time the caller chose (`--at`, `at`) says so in the audit log.
* **The UR decoder** holds each frame to the PSBT limit and to fragments that split the message it
  announces, before anything of it is kept, and assembles the message once (the `ur` crate's
  assembly copied the message once per fragment: 301 ms for 9,976 fragments, 9 ms now); it also
  completes from mixed frames alone where the `ur` crate's decoder waited for one more pure frame.
* **The release workflow** gives the job token, which can write the release, to the steps that run
  `gh` only, and no checkout keeps it in `.git/config`: the builds, which run the build scripts and
  procedural macros of every crate they compile, never see it. The release tag is held to
  `v<digits>.<digits>.<digits>`: a dispatched tag of two lines made a version with quotes, which
  later scripts write into their text.
* **The window's build sees no signing secret** (finding 16 of that audit, left open there). Tauri
  signed and notarized while it built, so `.github/workflows/release.yml` wrote the Developer ID
  certificate, its password and the App Store Connect key for the build step, where the build
  scripts and procedural macros of every crate of the window run. The window is now built with no
  secret (`cargo tauri build --no-bundle`, Tauri's command line 2.13.0), then packaged, signed and
  notarized by `cargo tauri bundle`, which compiles nothing and is the first step to receive the
  Apple secrets, given to it alone (no secret is written to `$GITHUB_ENV`; the key's file lives for
  one step). The unsigned build runs the same commands with the same options as before, split in
  two. `scripts/release-signing.mjs` holds every job to it: no secret given to a step that
  compiles, nor to a step before one (`scripts/release-signing.test.mjs`, five classes, and the
  audit's own case in `scripts/audit2.test.mjs`); the order of 0.1.1 is refused.

### Published

* **The library of 0.1.1 is out.** The nine crates (`bmk-core` to `bmk-ops`) are on crates.io and
  the WebAssembly module is on npm as `@btcmigrationkit/wasm`, all published on 2026-12-13 from the
  tag `v0.1.1`. The integration guide, the npm package's README, the release notes and
  [docs/PUBLISHING.md](docs/PUBLISHING.md) now say so, and the guide gives the dependency by version.

### Added

* **The provenance of every file of a release.** `.github/workflows/release.yml` has GitHub attest
  the eight files and `SHA256SUMS` (`actions/attest-build-provenance`, through Sigstore) before it
  publishes the release, in the one job that holds `id-token: write` and `attestations: write`;
  `gh attestation verify <file> --repo btcmigrationkit/btc-migration-kit` checks a download
  ([docs/RELEASING.md](docs/RELEASING.md), the README's "Checking a download"). From the next
  release on: 0.1.1 has no attestation.
* **Code signing, ready and off until its settings exist.** With the Apple secrets, the workflow
  signs the macOS app, its disk image and the four macOS programs with a Developer ID and has Apple
  notarize them; with the variable `WINDOWS_SIGNING` (`signpath` or `artifact-signing`) and its
  settings, it signs the Windows installer and programs with Authenticode, through SignPath
  Foundation or Microsoft's Artifact Signing. Without them every signing step is skipped and the
  release holds the same nine files under the same names, unsigned. A first step refuses a route
  given in part. [docs/RELEASING.md](docs/RELEASING.md) gives each route step by step and the
  exact name of every secret and variable; [CODE-SIGNING-POLICY.md](CODE-SIGNING-POLICY.md) says
  who signs what, under which rules, and what a signature tells.
* **The maintainer's signature of `SHA256SUMS`**, ready: `scripts/sign-sums.mjs` downloads a
  release's sums, refuses any but the files of the convention, signs them with minisign and a key
  kept offline, checks the signature against `keys/minisign.pub` and attaches
  `SHA256SUMS.minisig`. The key is not made yet ([keys/](keys/README.md)), and the script refuses
  until it is committed. A run of the workflow that writes `SHA256SUMS` again takes an older
  signature off the release.
* `scripts/release-signing.mjs` reads the release workflow and holds it to these rules; it and
  `scripts/sign-sums.mjs` are proved in five classes (`scripts/release-signing.test.mjs`,
  `scripts/sign-sums.test.mjs`, step `repo` of `scripts/ci.sh`).
* **The site links the code signing policy.** The footer of every page of btcmigrationkit.com, the
  home page and the download page included, ends its license line with a link named "Code signing
  policy" in each of its 16 languages, to [CODE-SIGNING-POLICY.md](CODE-SIGNING-POLICY.md) on
  GitHub; `web/page.test.mjs` holds it in five classes.


### Fixed

* **The planner, for real wallets** (the audit of completeness of 2026-12-13, points B5, B6, I4 and
  A1; `crates/bmk-plan/tests/audit_gaps_plan.rs` held each one by a test that failed, and
  `crates/bmk-plan/tests/audit_gaps_fixes.rs` holds each fix in five classes):
  * **A fee above the coins of the largest script still gets a plan.** The whole fee of a
    transaction came from its largest output: thirty deposits of 20,000 sats at 10 sat/vB got no
    plan ("an output of 0 sats after the fee is below the dust threshold"). What the largest output
    cannot pay and stay at its dust threshold, the next largest pays, and so on; a plan is refused
    only when the outputs together cannot pay, and the refusal says how much they could.
  * **A large wallet gets transactions a node relays.** One transaction for everything had no
    limit of weight: 1,100 addresses gave 435,658 weight units, above the 400,000 a node relays
    (Bitcoin Core's `MAX_STANDARD_TX_WEIGHT`), signed for nothing. Each transaction, in both
    groupings, is now cut so that its signed weight bound stays at or under 400,000, in the plan's
    order, every output of a script in the same one; the plan says how many transactions and why
    (`bmk plan`, the window, the plan's `warnings`: `cut_by_weight`), and a script whose outputs
    alone pass the limit is refused by name. The plan's format is still `migration-plan/1`: it
    always held several transactions, and `bmk psbt`, `bmk finalize --transaction N` and
    `bmk after` handle each.
  * **Inscriptions.** Outputs of 10,000 sats or less now stay unless asked (`--include-small`, the
    window's box), where the line was 1,000: 10,000 sats is the postage ord gave an inscription by
    default for years. And the sats of the inputs flow to the outputs in order, the fee last: the
    first sat of the last input could go to the miner (39 scripts of 50,000 sats and one of 10,000
    at 5 sat/vB). The scripts that pay the fee now
    come last, the largest last, and each script's outputs smallest first, so that the first sat of
    each input stays in a new output; when the fee is too large for that, the plan names the inputs
    whose first sat goes to it (`first_sat_to_fee`).
  * **The lock time is the chain's tip.** Every transaction's lock time was 0. It is now the height
    of the facts' tip, as Bitcoin Core, Sparrow and Electrum set it: a miner who mines the tip
    again cannot take the transaction with it (fee sniping), and the kit's transactions no longer
    stand out. The transaction is valid from the next block. The plan's context records it
    (`lock_time`). Every facts file gives a tip (`chain-facts/1`); the library
    (`bmk_plan::Options::tip_height`) leaves 0 when its caller gives none.
  * For the library: `bmk_plan::Options` has a new field, `tip_height`; `PlanError` has
    `FeeAboveOutputs` and `TooHeavy`; `Warning` has `CutByWeight` and `FirstSatToFee`, is
    `#[non_exhaustive]` and gives its text (`Display`); `MAX_STANDARD_WEIGHT` is new and
    `SMALL_OUTPUT_SATS` is 10,000. Code that builds `Options` by a literal adds the field.
  * The migration vectors (`vectors/migration/`) were written again (`BMK_WRITE_VECTORS=1 cargo test
    -p bmk-cli --test migration_vectors`). In the ten cases with a plan, every unsigned
    transaction's lock time is now 300, the facts' tip, and the plan's context says so; the two
    outputs of the wallet's script at index 0 are spent smallest first, and in `mixed-script-types`
    and `wpkh-include-small` the script that pays the fee comes last. So the txids, the plans'
    digests, the PSBTs, the answers and the finalized transactions change, and the check after lists
    the same outputs in that order. Nothing else does: the facts, the reports, the refusals, the
    fees, the weights, each script's destination index and amount, and every exit code are as they
    were. `crates/bmk-ops/examples/data/wpkh-at-rest.json` and the PSBT of
    `crates/bmk-transport/examples/qr_parts.rs` are copied again from them. Bitcoin Core 32.1 checked
    the new vectors again (`regtest/vectors-core.sh`, run by hand, outside the CI): it finalizes
    every accepted answer to the kit's transaction byte for byte, gets no plan transaction from the
    two refused ones, signs with the vectors' ECDSA signatures, and its answers pass `bmk finalize`.
* **A wallet with more than about twenty addresses to move gets its plan from a public server.**
  Each address moved takes a new one past every index the wallet used, and the plan accepts only
  addresses the server was asked about: with 22 addresses holding coins, or a change chain used
  further than the receive chain, the app (gap limit 20, fixed) and `bmk plan
  --accept-partial-history` found no plan. The facts and the scan now read every chain at least up
  to the wallet's highest used index, plus one address per script holding coins, by one rule both
  follow (`bmk_scan::derivation_reach`, with `ScriptUse` and `DerivationReach`; `bmk-sources` uses
  it, so the facts cover exactly the scripts the scan looks up). Wallets whose plan fits in their gap
  are read as before, and this rule changes none of the migration vectors. The app's Chain data
  step sets the gap limit (1 to 1,000, 20 by default) for the reading, the scan and the check after;
  a plan that still goes past what the server was asked says to raise it. The WebAssembly module
  (`wasm/pkg/`) is built again, its scan following the same rule.
* **An extended public key without its origin is refused before the signer meets it.** A `zpub`
  pasted alone gave a PSBT whose keys named the account key's own fingerprint: a signer that holds
  the seed found none of its keys and signed nothing, and the kit said nothing until the
  finalization failed. `bmk psbt` (and the API's `psbt`) now refuses, before writing anything, an
  input or destination key below the master given without `[fingerprint/path]`, and says to give the
  wallet's descriptor as the wallet exports it (Sparrow, Bitcoin Core, Coldcard), the facts staying
  valid; the app refuses it when the wallet is read, in plain words. Master keys (depth 0) are
  unchanged.
* **A destination of another script type than its account's path is refused.** From a plain `xpub`
  the app proposed `wpkh` first: the coins of a BIP 44 account went to P2WPKH addresses on
  `m/44h/...`, which neither the wallet nor a restore of the seed looks for. `bmk plan` refuses a
  `pkh`, `sh(wpkh)` or `wpkh` destination whose key origin names the purpose of another type (BIP
  44, 49, 84, 86), naming the path and the type to give (`bmk_inputs::account`); the app offers no
  such destination and proposes a receive address of the type that holds most of the coins, then,
  when the coins cannot tell, a plain `xpub`'s own (`pkh`).
* **The answer of the default signer is read.** Once its signatures are complete, a Coldcard gives
  back the finalized transaction rather than a PSBT: by QR, one code of hex up to 920 bytes, else
  BBQr parts of type `T`; on microSD, `-final.txn` in hex (its firmware, `shared/auth.py`). The kit
  refused it ("neither a binary PSBT, nor base64, nor hex"), the transaction it writes itself
  included, and Coldcard Q is the app's default signer. A signer's answer may now be that
  transaction, in hex or binary, as BBQr parts of type `T` or as `ur:bytes` (Sparrow's way), in `bmk
  finalize --answer`, the API's `finalize` and the app, whose answer buttons take a `.txn` and read a
  binary file as its hex. Nothing of it is trusted: it is decoded only as one whole transaction of at
  most 4,000,000 bytes, must be the plan's once its scriptSigs and witnesses are set aside (inputs,
  sequences, outputs, version, lock time), its signatures are taken out and each one verified (a key
  of the input's descriptor, the sighash recomputed from the plan, type `ALL`, or `DEFAULT` for
  Taproot), the kit rebuilds the scriptSigs and witnesses from its own PSBT, and the fee is held to
  the plan and its cap ([THREAT-MODEL.md](THREAT-MODEL.md)). New in the library:
  `bmk_transport::read_answer`, `Answer`, `MAX_TX_BYTES`, `UrDecoder::for_answers`,
  `BbqrDecoder::for_answers`, `bmk_finalize::answer_from_transaction`; `UrDecoder::new` and
  `BbqrDecoder::new` still read a PSBT only. [docs/MIGRATING.md](docs/MIGRATING.md) gives what each
  of the nine signers gives back, with the source of each fact: Coldcard, Passport on microSD and
  Sparrow give back a transaction, Keystone, Jade, SeedSigner and Krux a PSBT. Held by
  `crates/bmk-transport/tests/answers.rs`, the last part of `crates/bmk-finalize/tests/finalize.rs`,
  `crates/bmk-ops/tests/finalized_answers.rs`, `crates/bmk-cli/tests/finalized_answers.rs` and
  `desktop/dev/window.test.mjs`, in five classes; the three red cases of the audit
  (`crates/bmk-ops/tests/audit_gaps_answers.rs`) pass; a fuzz target `answer` reads arbitrary
  answers and holds them to the plans of the vectors. This fix changes none of the migration vectors.
* **The command line for a person without a node** (the audit of completeness of 2026-12-13, points
  I3, A2, A5 and A7; the four cases of `crates/bmk-sources/tests/audit_gaps_journey.rs` that failed
  pass, and each fix is held in five classes there, in `crates/bmk-cli/tests/fix_core_release.rs`
  and in `crates/bmk-custody/tests/custody.rs`):
  * **`bmk plan` says that one transaction links every address it spends.** For each transaction
    that spends more than one address it says, in the site's words, that moving several addresses
    in one transaction tells the chain they belong together; read through a server, a public one
    included, that no output can be shown safe to leave, so the whole wallet goes together; and how
    to keep addresses apart (BIP 329 labels and `--per-cluster`). On its error output and in the
    `warnings` of the API's `plan` answer, never in the plan's file.
  * **`bmk psbt --facts`** takes the previous transactions from the facts the plan was made from
    (those of `bmk-facts esplora`, `light` and `wallet` list every one), each held to the txid the
    facts name it by; `--prev-txs` stays, and both may be given. The API's `psbt` takes `facts` the
    same way. Every input but a Taproot one still needs its previous transaction: a legacy input's
    proves its amount (the second security audit), and facts that do not list it are refused,
    nothing written.
  * **A fee rate below 1 sat/vB.** Bitcoin Core relays from 100 sat/kvB, 0.1 sat/vB, by default
    since its version 29.1 (`-minrelaytxfee`, `DEFAULT_MIN_RELAY_TX_FEE` in `src/policy/policy.h`,
    still 100 in 32.1; the release notes of 29.1 say it). `--fee-rate` (and the API's `fee_rate`,
    now a JSON number) takes a whole number or a decimal of at most three places, at least 0.1; the
    plan pays at least that rate (0.15 is kept as 0.152, a whole number of satoshis per 1,000 weight
    units), and its context writes a decimal rate as a decimal and a whole one as before. The
    custodian's gate reads a decimal rate (it took one for the largest rate and refused it).
  * **An output a payment waiting in the mempool spends is named before the plan spends it again.**
    `bmk-facts esplora` asks the server, for each script holding coins, what waits in its mempool
    (`/scripthash/<hash>/txs/mempool`), checks each transaction against its txid, and names in the
    facts each unspent output one of them spends (`mempool_spends`, [docs/FACTS-FORMAT.md](docs/FACTS-FORMAT.md);
    a server without that route says nothing). Never evidence: the output stays in `utxos[]` and no
    level changes. `bmk plan` names each one it spends again with the waiting transaction: a
    payment would be replaced at a higher fee, the migration's own transaction is (the fee bump).
  * For the library: `bmk_ops::migrate::PlanRequest::fee_rate` is a `bitcoin::FeeRate`, read from a
    person's text by `bmk_ops::migrate::fee_rate` (`MIN_FEE_RATE_SAT_KVB`); `precheck_plan` takes a
    `FeeRate`; `previous_transactions` and `previous_transactions_of_facts` are new;
    `bmk_core::facts_json::FactsCounts` counts `mempool_spends`; `bmk_sources::script_scan::ScriptIndex`
    has `mempool_txids` (none by default: an Electrum server or a Core wallet names nothing yet) and
    `Scanned` has `mempool_spends`. The WebAssembly module (`wasm/pkg/`) is built again, its facts
    parser reading the new member. None of the migration vectors changes.
* **A release's text.** `.github/workflows/release.yml` sent the release notes as they are, and
  their relative links (`../CHANGELOG.md`, `RELEASING.md`, `PUBLISHING.md`, `INTEGRATING.md`,
  `../THREAT-MODEL.md`) answered 404 on the page of the release 0.1.1. The workflow now writes the
  text with `scripts/release-body.mjs`, which makes each relative link absolute at the release's tag,
  its anchor kept, and stops the release on a link to nothing; `scripts/release-body.test.mjs` holds
  it (step `repo`).
* **The library is not published yet.** The release notes of 0.1.1 and the npm package's README
  ([wasm/README.md](wasm/README.md)) gave the nine crates and `@btcmigrationkit/wasm` as if they were
  on crates.io and npm: they now say that they are ready for crates.io and the npm registry but not
  published yet ([docs/PUBLISHING.md](docs/PUBLISHING.md)), and the README gives the install from a
  checkout of the repository until they are.
* **The download page links `SHA256SUMS` itself**, where it says to download it, before the
  commands that read it, in its sixteen languages; it linked only the release's page.
* The audit's proofs of the migration (`crates/bmk-cli/tests/audit_migration.rs`) announced five
  classes and held two: a plan from the report's own facts made and its PSBT marking the
  destination's output (passing), the fixes leaving an honest plan and its PSBTs as they were
  (neutral), each report planning from its own facts only, both ways, and the PSBT's derivation of
  the destination derived back to the script it pays (inverse).
* **What a holder reads on the site and in the guide** (comprehension audit of 2026-12-13), in the
  site's sixteen languages:
  * the move's step 3, on the home page and in its learn article, says that a public server answers
    Not known for a new address, and that this is the expected answer: it said the key "must not
    show as visible", next to a check that answers "Not known, treat it as visible";
  * the download page and the guide no longer promise a migration from a list of addresses: it can
    be checked, not moved, as the app needs a new address of the same wallet;
  * a new page of the guide, [Where do I find my descriptor or xpub?](docs/guide/find-your-public-data.md),
    gives the way in Sparrow, Electrum, Bitcoin Core, Coldcard, Ledger Wallet and Trezor Suite, each
    checked against its maker's pages and cited, and says that an extended public key alone is not
    enough to sign: the descriptor with its origin, or the wallet's export;
  * the census names its third counter "Other output types", as "Not known" says on the same page
    that a reading left the key open;
  * the learn articles send a whole wallet to the app and its download page (a new link target,
    `download`), the command line as the other way, and no longer call the migration in progress;
  * the download page says that the app and its documentation are in English, explains the macOS
    "damaged" message with the install guide's command, and says that a custodian's approvers sign
    with the command line (`bmk-custody`);
  * the guide names the levels as the site does (Key already visible, Visible when spent, Not
    known), the code of BIP 362 beside each name, and its answer on kept outputs starts with the
    public server, where they read Not known and are moved.
  `web/audit-ux.test.mjs` holds the findings and the corrections in five classes, in step `web` of
  `scripts/ci.sh`.
* **The app's "Migrate a wallet" for a holder without a node** (the comprehension audit of
  2026-12-13, its three blocking points and its findings on the app; the completeness audit of the
  same day, I1, I2, I3 and A4, the window's side):
  * **a migration read through a public server ends.** Read from a server's partial history, every
    output whose spend no server showed is Not known (`UNDETERMINED`), the coins a migration just
    moved included: the report offered to move them again, without end. Now they read Optional,
    a banner says that Not known is expected, even right after a migration, and the plan keeps them
    unless the person ticks **Also move the Not known outputs**; the outputs whose key the chain
    shows move either way. The local API's `plan` takes `keep_undetermined` (`bmk_ops::migrate::plan_keeping`),
    and the plan lists each output kept so with the reason `undetermined`; without it, the plan
    moves them as before, and `bmk plan` does;
  * **a list of addresses is said, at step 1, to be checked and not migrated**, with what to add
    instead (the xpub or zpub with its origin, or the descriptors); a fold **Where do I find it?**
    under the first field gives the ways of the guide's page;
  * **the fee rate comes from the server's estimates** (Esplora's `GET /fee-estimates`, Electrum's
    `blockchain.estimatefee`, read from the server the facts came from and no other, by the window's
    new command `fees`): Slow, Normal and Fast, each in sat/vB, Normal chosen; a rate below the slow
    estimate or above twice the fast one is warned of. A rate may be a decimal, at least 0.1 sat/vB,
    once the API takes one;
  * **Raise the fee**, for a sent transaction that waits: the plan made again from the same chain
    data at a higher rate spends the same coins to the same new address and replaces it (BIP 125);
    the check after is complete with the first transaction if it confirms first;
  * the plan says when a transaction spends several addresses that they are linked on the chain,
    with the site's words and the way to keep groups apart; it lists every output it keeps, with why
    and what would move it; it never says that the person accepted a partial history;
  * the sign step shows what the signer must show (each amount and new address, in full, and the
    fee) and to stop otherwise; its buttons say what they do ("Prepare the transaction for your
    signer", "Save the file for the signer", "Transaction id");
  * the levels are the site's (Key already visible, Visible when spent in green, Not known), the code
    small beside them on the report; the checks after the move are sentences, the levels named;
  * the migration is complete after 6 confirmations, as `bmk after` counts them, not after 1: a
    reorganisation could undo what one confirmation said done. The arrival says "2 of 6" until then;
  * every refusal says what to do in the window, the kit's words and code folded under **Details**
    (`desktop/ui/plain.js`): a fee above the cap, a rate the kit refuses (checked by the window
    first), an answer without signature or for another transaction, a plan opened as the policy;
    no refusal names an option of the command line; a server that answers 429, 502, 503 or 504 is
    busy, with **Try again** and **Choose another server**; a key or an address of another network
    names the network to choose; an Ethereum address is named as such; a server of this computer
    that does not answer asks whether it runs;
  * transactions and answers are numbered from 1, in both ways through the window, and so are the
    files saved; the custodian's checks show dates and grouped amounts.
  `desktop/dev/audit-ux.test.mjs` (the audit's findings, now held) and `desktop/dev/fix-window.test.mjs`
  join step `desktop` of `scripts/ci.sh`; the native side's cases are in
  `desktop/src-tauri/tests/personal.rs`, the kept reason's in `crates/bmk-plan/tests/kept_undetermined.rs`,
  the estimates' in `crates/bmk-sources/tests/fee_estimates.rs`. The vectors are unchanged.
* **The site says what to give the app**: "your descriptor, or your xpub/zpub with its origin",
  with a link to the guide's page on where each wallet shows it, on the download page and in two
  learn articles, in the sixteen languages (the app refuses an extended public key without its
  origin). The guide says that the app keeps the Not known outputs unless asked, how to raise a
  fee, why 6 confirmations, and what the signer must show; its pictures of the report and of the
  check after, and those of the app's test walk, are redrawn with the levels' new names.

## 0.1.1 (2026-12-13)

A person's whole migration in the app, downloadable builds, the library ready for wallet makers,
the documentation site, and the fixes of the audit of 2026-12-13. The files are not signed yet.
Release notes: [docs/release-notes-0.1.1.md](docs/release-notes-0.1.1.md).

### A person's whole migration, in the app

* **"Migrate a wallet", in the window** (`desktop/`, the app BTC Migration Kit), beside "Custodian
  mode": a person's whole migration with nothing else to install and no node of their own. The
  wallet's public data (descriptors, extended public keys, a Coldcard export, Bitcoin Core's
  `listdescriptors` or addresses; a recovery phrase or a private key refused before reading, the
  field emptied, the text never repeated); the chain read through a public Esplora server after one
  agreement (mempool.space first, blockstream.info second), one's own server or a facts file as
  options; the report as JSON and PDF; the plan; the PSBT as a file or animated QR codes; the
  answer pasted or opened, finalized and held to the plan; the transaction sent through the same
  server only once the person confirms it; the check after. Played end to end on testnet4 on
  2026-12-13 (transaction f80b3322...5bb66e, block 166,254). The custodian mode still connects
  nowhere; "Migrate a wallet" connects only to the server chosen.
* **`bmk plan --accept-partial-history`** (`accept_partial_history` in the API): a server's index
  proves a destination fresh only when the facts come from a server asked about each script and its
  neighbours, about exactly the scripts the scan derived, no extended public key of the destination
  declared disclosed, and the index taken past every index used and within the addresses asked
  about; the plan records that proof (`freshness`) under its digest.
* **Downloadable builds** (`.github/workflows/release.yml`, [docs/RELEASING.md](docs/RELEASING.md)):
  the app for macOS (universal .dmg), Windows (NSIS installer) and Linux (AppImage and .deb), the
  command line for four targets, and `SHA256SUMS`, attached to the release of each tag; not signed
  yet.
* **The documentation site**, https://docs.btcmigrationkit.com: `docs/` published as three GitBook
  spaces by `scripts/publish-docs.mjs`, the app step by step with pictures, every command and option
  held to its help; the guides read the chain through a public server, a node being an option.
* **The download page** of the site (`/download/`, in 16 languages), and the exposure counters of the
  whole chain on the home page and the download page, from the public census of btc-exposure-index
  (CC0-1.0) at block 975,019.

### The library, ready for wallet makers

* **Nine crates ready for crates.io** (`bmk-core`, `bmk-inputs`, `bmk-scan`, `bmk-plan`,
  `bmk-psbt`, `bmk-transport`, `bmk-finalize`, `bmk-custody`, `bmk-ops`), not published yet: each
  with its description, licence files, repository, documentation link, keywords, categories and
  README, every public item documented (`missing_docs`), and examples the CI compiles and runs.
  `bmk-sources`, `bmk-api`, `bmk-cli` and `bmk-wasm` stay in the repository.
  [docs/PUBLISHING.md](docs/PUBLISHING.md) says why, in what order the nine go out, and with which
  commands; the CI's `build` step packages them as crates.io would receive them (`cargo package`)
  and builds their documentation with warnings refused (`cargo doc`), which found an ambiguous link
  in `bmk-psbt`, now fixed.
* **The npm package `@btcmigrationkit/wasm`** (`wasm/`), not published yet: the WebAssembly module
  unchanged, an entry for Node.js that instantiates it at import, TypeScript declarations of the
  functions and of the JSON they return, a README, and an example for Node.js and one for a page,
  held by `wasm/package.test.mjs`.
* **The integration guide** ([docs/INTEGRATING.md](docs/INTEGRATING.md)) shows how a wallet
  classifies its outputs and prepares a migration with the library, from JavaScript and from Rust;
  every snippet of the guide and of the READMEs is part of an example the CI runs, and a test holds
  them to it.
* `bmk_ops::Failure` implements `std::error::Error`.

### Fixed

* **A plan from other facts than the report's is refused**: the report records the SHA-256 of its
  facts, and `bmk plan` now compares it. A plan whose outputs do not pay its destination is refused
  when read, so `bmk psbt` never marks such an output as the destination; a PSBT too large for the
  signer's QR codes is still written as a file, with a warning.
* **The local API reads each connection in its own thread** (at most 32, 60 seconds each), the calls
  still one at a time: a client without the cookie no longer holds up the owner's calls. `bmk-api
  --help` answers, and cargo-deny reads the window's lock file.
* **The custodian's gate is checked against the plan's transactions.** It read the destination,
  the amounts and the fees in what the plan declares, never in the unsigned transactions: a plan
  rewritten with its digest recomputed, paying another script, passed the gate with a quorum of
  one, as did fees declared too low or an input taken out of the list. Each transaction is now held
  to the plan before the policy is evaluated.
* **A recovery phrase in a Coldcard file is refused.** A phrase in the multisig configuration or in a
  member of a generic export was skipped and the file accepted; it is now refused without being
  repeated.
* `bmk-custody --help` prints its whole help and exits 0.
* **A pasted PSBT text whose tenth byte falls inside a character is refused.** `read_psbt` sliced
  the text at its tenth byte to look for the hex magic and panicked there; it now compares bytes.
  Found by fuzzing the QR decoders.
* The README lists exit code 7 (`psbt`, `finalize`, `after`: a check before or after the broadcast
  failed).
* `scripts/ci.sh` follows `CARGO_TARGET_DIR` for the steps that run the binaries it built.
* **A server whose name gives several addresses is read at the first one that can be reached.**
  The sources tried only the first address the resolver gave: a public Esplora with two of its
  sixteen addresses down failed whenever one of those came first, and a local server bound to
  127.0.0.1 and named `localhost` failed where `localhost` gives `::1` first. Each address is now
  tried in turn when no connection could be made there; a request that reached a server is never
  sent again to another address. Under the local-only default, a name is refused when any of its
  addresses is not on this machine.
* **`bmk finalize` takes an answer the signer finalized.** Bitcoin Core finalizes unless told not
  to (`walletprocesspsbt` without `finalize=false`), and its answer then keeps no partial
  signature: the kit refused it with miniscript's words. The signatures of the final scriptSig and
  witness are now taken out, each matched to the key of the input's script it verifies under, and
  checked like any other against the sighash the kit computes from the plan; the final fields
  themselves are never used (the kit rebuilds them from its own PSBT), and the transaction is held
  to the plan as before. A signature that verifies under no key of the script is refused. An input
  short of signatures now says which input, and that every cosigner's answer is needed.
* **`bmk psbt --help` reads the previous transactions from the public server.** `--prev-txs` named
  the person's node as their source; it now names the same public server as the facts
  (`https://mempool.space/api/tx/TXID/hex`, for one), a node of one's own as an option.
* **`bmk finalize` says where to broadcast without a node.** Its last line sent the transaction "on
  your own node"; it now names the public server's broadcast page for the plan's network
  (`https://mempool.space/tx/push` on bitcoin), its API, and a node of one's own as an option
  (regtest, which has no public server, keeps the node). `--out`'s help says the same.
* **The window's Finalize step names a public server's broadcast page.** The custodian mode, and a
  person's migration whose facts came from a file, said to broadcast "on your own node"; they now
  show the public server's broadcast page for the network, then the commands of a node of one's own
  as an option. The previous transactions' card names the server the facts came from first.
* **The window's refusals say what to do.** A recovery phrase's refusal ends with its period; a
  server on another machine not agreed to says to agree with the button of the window, not to pass
  `--allow-remote`, an option of the command line; a server that does not answer (no address, no
  connection, a time out, a cut) is no longer shown as "Refused" with curl's words: "No answer from
  the server" says to check the connection, then offers "Try again" and "Choose another server",
  the source's words folded under "Details". A broadcast that gets no answer says that sending the
  same transaction again does no harm.
* **The learn pages put the public server first.** The article on moving bitcoin read the facts
  "with a complete history from your own node" and broadcast "from your own node", and the page that
  presents the kit said it never broadcasts a transaction, which the window does once the person
  confirms it. In the 16 languages, the facts now come from a public server or a node of one's own,
  the transaction goes out through a public server's broadcast page or from a node of one's own, and
  only once the person confirms it.
* **A wallet whose every spending path needs a relative lock time gets a plan it can sign.** Every
  planned input had the sequence `0xfffffffd`, which disables relative lock times: a wallet whose
  only path needs `older(144)` got a plan no signature could make valid, and `bmk finalize` refused
  it. Such an input now carries, in its sequence, the earliest `older()` that opens a path (BIP 68),
  still replaceable; an input whose every path needs an absolute lock time (`after()`) is refused by
  name, since a plan leaves the lock time at 0.
* **A recovery phrase written one word per line is named as one.** An address list or a descriptor
  file holding a phrase across its lines (numbered or not, or a few words per line) was refused at
  its first line as "not a valid Bitcoin address" or "not a descriptor"; it is now refused as a
  recovery phrase before any line is read, still without repeating it, by the command line and by
  the WebAssembly module, rebuilt.
* **`wasm/module.test.mjs` runs the `bmk` cargo built.** With `CARGO_TARGET_DIR` set, it ran the
  repository's `target/debug/bmk` instead; it now reads `CARGO_TARGET_DIR` as `scripts/ci.sh` does.

## 0.1.0 (2026-12-12)

The first release. It is built from source and not signed; the first signed, reproducible release
is planned. Release notes: [docs/release-notes-0.1.0.md](docs/release-notes-0.1.0.md).

### What it contains

* **The exposure scanner** (`bmk scan`): BIP 362 version 0.8.1, the four levels with the action key
  of its Appendix A and the evidence behind each level, from public wallet data (output
  descriptors, extended public keys, address lists, Bitcoin Core `listdescriptors` exports, the
  Coldcard generic export and multisig setup file) and a file of chain facts. A JSON report with its
  digest, and a PDF drawn from the report alone. P2MR follows BIP 360 version 0.13.0. No network
  connection.
* **The sources of chain facts** (`bmk-facts`): a local index of every block read from Bitcoin Core's
  REST interface (the only complete history), an Electrum server, an Esplora server, a watch-only
  wallet of Bitcoin Core, Bitcoin Core's UTXO set, the tables of btc-exposure-index, and a compact
  filter signed by its publisher, for a person without a node.
* **The migration** (`bmk plan`, `bmk psbt`, `bmk finalize`, `bmk after`): the outputs whose key is
  visible planned to fresh hash-committed addresses (never Taproot), unsigned PSBTs as files or as
  the QR parts the signer reads (BBQr or UR), the signatures verified and the transaction held to the
  plan before anything is broadcast, and the check on chain after it.
* **The custodian mode** (`bmk-custody`): a policy signed by a quorum of its approvers, approvals of
  each plan by quorum, no PSBT and no transaction outside the policy, an audit log whose alteration
  is detectable, and exports of a batch as JSON and CSV.
* **The local API** (`bmk-api`): the same operations as JSON-RPC 2.0, on a loopback address or a
  Unix socket, with a cookie.
* **The custodian's window** (`desktop/`): the custodian mode step by step in a desktop window, every
  step a call of the local API.
* **The WebAssembly module** (`wasm/pkg/`, rebuilt byte for byte by `node wasm/build.mjs --check`)
  and **the site** (`web/`, btcmigrationkit.com): an address check that runs the module in the
  browser and sends nothing unless the visitor picks a public server, and 12 articles, both in 16
  languages.
* **Vectors and checks**: every vector of BIP 362 and the 145 vectors of its reference
  implementation; thirteen end-to-end migration vectors, checked against the reference
  implementation and against Bitcoin Core; the differential bench; tests in five classes; the CI of
  `scripts/ci.sh`.

### Known limits

* Not signed, and no reproducible build of the command-line tools or of the window is published
  yet.
* The QR formats of Keystone, Passport, Jade and SeedSigner follow the vendors' documentation and
  have not been tried on the devices themselves.
* The full mode's index replays the stored chain in memory at each query: fine on a test chain, not
  yet on the main chain. A main-chain rebuild of the index tables has not been compared with
  btc-exposure-index yet.
* Not yet: `musig()` key expressions (BIP 390), BIP 322 signed messages, the speed target for
  100,000 addresses.
* Which public types of the library crates may change is set out in
  [docs/API-STABILITY.md](docs/API-STABILITY.md); the threat model is
  [THREAT-MODEL.md](THREAT-MODEL.md).
