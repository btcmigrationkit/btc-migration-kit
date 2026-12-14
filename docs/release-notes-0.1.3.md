# btc-migration-kit 0.1.3

The fourth release of btc-migration-kit. It answers the kit's third security audit, made on
2026-12-14 on the code of 0.1.2: of its 208 verdicts, each held by a test, 63 found a defect, two of
them critical. This release fixes 62 of them, and the defects their fixes found on the way; the last
one is not in the code: the protection of `main` and the release tags on GitHub, set once the release
is published. It also adds Locker Vault to the signers. The full list is in
[CHANGELOG.md](../CHANGELOG.md).

The files carry no developer certificate yet: macOS and Windows warn the first time they are opened,
and [RELEASING.md](RELEASING.md) says what that looks like. GitHub attests the provenance of every
file, which `gh attestation verify <file> --repo btcmigrationkit/btc-migration-kit` checks, and the
maintainer's two signatures of `SHA256SUMS`, made once the release is out, are checked with the keys
of [keys/](../keys/README.md).

## For a person who migrates

* **A fee rate typed with a comma.** In the macOS app under an English system, "0,15" was planned at
  15 sat/vB and "1,5" at 15: the web view dropped the comma, and only the fee cap bounded the loss.
  The app now reads the rate as typed, a comma or a point as the decimal separator, refuses a whole
  number with a leading zero by name, and no longer lets the mouse wheel change it.
* **New addresses your wallet shows.** Read through a public server, a migration's new addresses
  came after the highest index any chain of the wallet used: a Taproot account of 26 addresses moved
  to a SegWit account never used was paid at its indexes 26 to 51, where the wallet does not look
  (the coins were still yours). They now follow the last index the destination's own chain used, and
  a destination 20 or more unused addresses away is refused. A second migration made while the first
  waits no longer pays the same address, and a destination off its account's receive and change
  chains is refused.
* **What a migration leaves.** An output of 10,000 sats or less kept on an address the migration
  spends is named, since the migration shows its key, and the check after takes its new level. A
  plan of many bare multisig outputs is cut into transactions that Bitcoin Core relays.
* **Servers.** The kit reads a wallet from an Electrum server that runs Fulcrum or ElectrumX, which
  it could not. On the main network every block it relies on must carry real work, above a floor
  pinned in the kit: a server could make up a block holding coins never received, or six blocks that
  made the app call a migration complete while the server kept its transaction. The plan's lock time
  is read from the chain, not from the server's word, and a block arriving while the wallet is read
  no longer makes the reading fail.
* **The app keeps the migration** once a transaction is sent, until the check after says it is
  complete: close the app and open it again, and its first page offers to check the arrival or to
  forget the migration. It keeps public data only, never a key.
* **Raise the fee**, once the first of a plan's two transactions has confirmed, now ends on "The
  migration is complete"; and the plan says, when it can, whether Bitcoin Core will take the
  replacement, or else the rate it would take.
* **What a server writes** in an error is shown apart, under "What the server said", never as the
  app's own sentence, where a server could write instructions that read as the app's. A transaction
  a block already holds is "Already in a block", not a refusal.
* **Before sending.** The plan shows the block its transactions are locked to, the server's tip is
  read again just before sending, a double click sends once, a field changed after the plan is
  named, and amounts read 50 000 sats, never with a comma that could pass for a decimal one.
* **Secrets.** The command line no longer repeats a text it could not use: a recovery phrase in
  French, Spanish, Italian, Japanese, Korean or Chinese, or a private key in hexadecimal, given by
  mistake, came back on its error output. The phrases of the ten BIP 39 word lists, mini keys,
  BIP 38 keys and keys cut by a line break are refused as secrets wherever the kit reads a wallet; a
  valid Taproot address is no longer taken for a phrase; no program makes a file of a name that
  looks like a secret; and the address-check page finds the coins of an address pasted in capitals.
* **Locker Vault** is the tenth signer: it reads the kit's PSBT as the parts of a UR `crypto-psbt`
  code, on Bitcoin's main network only, and the app reads its watch-only code (`ur:crypto-account`)
  as the account's receive and change addresses
  ([where to find it](guide/find-your-public-data.md)).
* **Two defects of 0.1.2** that the proof on the main network found are fixed: the app reads
  mempool.space's fee estimates, which it took for no estimate, and no longer warns of a deposit
  when it sees the migration's own inputs while its transaction waits.
* **The matrix on the main network**: before this release, 0.1.3 moved real bitcoin by the paths the
  proof had not taken: other address types, a multisig, a Locker Vault account, blockstream.info
  and a public Electrum server, the local API, the command line and the custodian's mode. What it
  found is fixed here: among others, a plan per label made without the labels after the window was
  reopened, the rest of a plan offered only as a raise, a server's limit by the hour answered with
  "try again in a minute", and a wallet given as one `<0;1>` descriptor that could not migrate to its
  own receive chain ([the matrix](guide/mainnet-matrix.md)).

## Security

The third security audit read the code of 0.1.2 in six areas: where the coins go, what a server
says, the classification and the secrets, the decoders and the custodian's mode, the window, and the
release. Of its 208 verdicts, each held by a test, 145 held and 63 found a defect: 2 critical, 16
high, 23 medium and 22 low. This release fixes 62 of them, each held by the audit's own test and by
tests of its fix in five classes, among which:

* the command line repeated, on its error output, a recovery phrase or a private key it did not
  recognise (the two critical findings); the API, the WebAssembly module and the window never did;
* the phrases of the French, Spanish, Italian, Japanese, Korean and Chinese word lists were not
  reliably named as secrets (no Japanese, Korean or Chinese one was), and a valid Taproot address
  could be taken for one;
* a private key on a comment line of an address list was accepted;
* on the main network a block without proof of work was accepted, so that a server could invent
  coins, or six confirmations of a transaction it never relayed;
* the Electrum source could not read a server that runs Fulcrum or ElectrumX;
* the custodian's gate held the fee rate a plan states, not the one its transactions pay;
* in the macOS app, a fee rate typed with a comma was planned ten or a hundred times higher;
* the new addresses of a migration read through a server could come after the wallet's gap limit;
* the release workflow compiled in jobs whose token could write the repository, the jobs where the
  signing secrets would be read.

The last one, low, is not in the code: `main` and the release tags are not protected on GitHub yet,
and their two rulesets ([RELEASING.md](RELEASING.md)) are set once the release is published. The 2
critical defects and the 16 high ones are all fixed in this release.

Fixing them found more, fixed too: no program of the kit makes a file of a name that looks like a
secret; `bmk-api`, `bmk-facts` and `bmk-custody` repeat no name they do not know; a BIP 38 key, and
an extended private key cut by a line break, are named; the address-check page checks its tip and
the tip's work as the kit does; a JSON file that writes a member twice is refused; a clock set back
no longer breaks the custodian's log.

What the audit found holding counts as much: no difference from the reference implementation of
BIP 362 on 8,000 generated cases; on 3,000 generated wallets, and on every transaction that
Bitcoin Core 32.1 judged, no sat went anywhere but to the destination or to the fee the plan states;
no signer's answer changed the transaction; the command line, the local API and the WebAssembly
module wrote the same report byte for byte; what was published (the crates and the npm package of
0.1.2, the site, the documentation) is what the repository produces, byte for byte; 13.6 million
runs of the decoders' fuzzing found no crash.

The four audits of 2026-12-13 and their fixes are in the notes of [0.1.2](release-notes-0.1.2.md)
and [0.1.1](release-notes-0.1.1.md). What the kit defends and what it does not is set out in
[THREAT-MODEL.md](../THREAT-MODEL.md).

## For wallet makers: the library

`bmk-core`, `bmk-inputs` and `bmk-scan`, the crates [API-STABILITY.md](API-STABILITY.md) covers,
only add, and `bmk-scan` does not change: code written for 0.1.2 builds unchanged. What they answer
changes. `bmk-inputs` names more secrets (the phrases of the ten BIP 39 lists, a mini key, a BIP 38
key, a key cut in pieces, 64 hexadecimal digits where a key cannot stand) and no address, and reads
an account's `ur:crypto-account` code as its descriptors (`bmk_inputs::ur_account`). The facts
parser of `bmk-core` counts as published each key that an unspent P2PK, bare multisig or P2TR output
shows, so a level can rise for facts that list such an output without the transaction that made it.

The other crates make no promise yet; what to change in code that uses them:

* `bmk-psbt`: `Signer` has a tenth variant, `LockerVault`; it is not `#[non_exhaustive]`, so a
  `match` that names every signer must name it too.
* `bmk-plan`: `Warning::CutBySignatureOperations` and `PlanError::TooManySignatureOperations` (both
  enums are `#[non_exhaustive]`), and `MAX_STANDARD_LEGACY_SIGOPS`.
* `bmk-ops`: `migrate::GAP_LIMIT`, `migrate::INCREMENTAL_RELAY_SAT_KVB`,
  `migrate::replacement_minimum` and `path_holds_secret`, and new refusals, among them a JSON text
  that writes a member twice.
* `bmk-custody`: `member_written_twice`; `log::next_line` refuses a time before the last line's.
* The local API: a call that stops on a defect answers -32603, and an unknown method or parameter is
  answered with the names the API has ([API.md](API.md)).
* The facts format (`chain-facts/1`) has new optional members, `mempool_pays` and, in
  `mempool_spends`, `fee_sats` and `vsize`, never evidence ([FACTS-FORMAT.md](FACTS-FORMAT.md)); the
  parser of 0.1.2, which refuses unknown members, refuses a file that carries them.

The crates and `@btcmigrationkit/wasm` go to crates.io and npm from this release's tag, as
[PUBLISHING.md](PUBLISHING.md) describes; [INTEGRATING.md](INTEGRATING.md) is the guide.

## Publication

* **No secret where code compiles.** The release workflow compiles the command line and the window
  in jobs that read no secret and whose token can only read, and signs and attaches in jobs that
  compile nothing. It checks the tag out by its full name, and refuses to build again a release
  already published.
* **The licences of the crates.** Every archive of the command line, and every bundle of the window,
  carries `THIRD-PARTY-LICENSES.txt`: the licence and notice files of each crate compiled in.
* **The pictures of the app** on the download page, taken before 0.1.1, are those of a migration on
  the main network with this release's window: the report, the signer's answer, and the check after,
  the migration complete with at least six confirmations.
* **Provenance and signatures.** GitHub attests every file of the release and `SHA256SUMS`; the
  maintainer signs `SHA256SUMS` with two keys, Ed25519 and SLH-DSA (hash-based signatures), whose
  public keys are in [keys/](../keys/README.md). No file carries a developer certificate yet:
  [CODE-SIGNING-POLICY.md](../CODE-SIGNING-POLICY.md) says who signs what, and how.

## What it never does

It never asks for, derives or prints a wallet's private key or recovery phrase, and never signs a
transaction. The command line never broadcasts; the app broadcasts a transaction only once the
person confirms it, through the server they chose. The scanner opens no network connection. It gives
no score and claims nothing beyond what the chain shows.

## Known limits

* **Signatures.** No file carries a developer certificate: macOS and Windows warn at the first
  launch ([RELEASING.md](RELEASING.md)).
* **Signers.** The hardware signers and Locker Vault have not been tried on the devices themselves:
  what each reads and gives back is taken from its maker's documentation or its code. Locker Vault
  signs on Bitcoin's main network only.
* **What a server can still do.** A server can leave a transaction out: a new address proven fresh
  by its index is fresh as far as it knows, and a complete history from one's own node is the
  stronger proof. On the main network, a server with mining hardware can still make up blocks that
  carry the work of the kit's floor, at least a sixteenth of the work of a block of the checkpoint's
  period, six of them for six confirmations; reading the chain again from another server, or from
  one's own node, closes that. Going back from the checkpoint (block 979,776) the floor falls
  fourfold per retarget period, to the network's minimum some eleven months before it: an old block
  can be made up at little cost, to add an output that does not exist or show a spend, never to hide
  an output. Were the network's difficulty to fall below a sixteenth of the checkpoint's, the kit
  would refuse every reading until a release with a newer checkpoint.
* **Test networks.** The headers' work is not checked on the test networks, whose coins have no
  value.
* **The mempool** is never evidence. An Esplora server is asked about the first unused address of
  each chain, and the next while one is paid: a waiting payment to an address further on is not
  seen. Facts read from a node's blocks or by a wallet of Bitcoin Core say nothing of the mempool,
  and the plan says so.
* **Secrets** are refused by their form: a phrase of fewer than 12 words, with a word longer than 12
  letters, or with its Japanese or Korean words written without a space, is not named as one, though
  it is not repeated either; a phrase written on comment lines is prose; and a key cut in pieces is
  named only when its pieces, apart by white space alone, make the whole key.
* **The address-check page** checks its tip and the tip's work; the transactions a server lists
  there remain the server's word.
* **The custodian's log.** After a line written while the machine's clock was set ahead, no writer
  appends until the clock passes it: start a new log, and the old one still verifies.
* **The migration the app keeps** sits in its web view's storage: while it is kept, a program of the
  same user can read which addresses belong to the wallet, never a key.
