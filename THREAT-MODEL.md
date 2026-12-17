# Threat model

Version covered: 0.2.0, the seventh release: the exposure scanner, the sources of chain facts, the
migration, the custodian mode, the local API, the kit's window and the address-check page.
This document is revised with every version.

## What the tool does

`bmk scan` reads public wallet data (output descriptors, extended public keys, address lists,
Bitcoin Core and Coldcard exports), a JSON file of chain facts, and optional declarations of
off-chain disclosure; it classifies each unspent output under BIP 362 and writes a JSON report and
a PDF. `bmk-facts` writes the facts from a source the user names. `bmk plan`, `bmk psbt`,
`bmk finalize` and `bmk after` plan the migration of the outputs whose key is visible, write
unsigned PSBTs for the user's own signers, verify what the signers return against the plan, and
check the result on chain. `bmk-custody` adds a signed policy, approvals and an audit log for a
custodian; `bmk-api` serves the same operations on this machine; `desktop/` is a window over that
API, for a person's own migration and for a custodian; `web/` is a static page that runs the
classification in a browser. None of them holds a wallet key or signs a transaction. Only the
window broadcasts one, in a person's migration, through the server the person chose for the facts,
once the person confirms it.

## Assets

1. **The correctness of each level.** The worst failure is a level that understates exposure, for
   example `EXPOSED_ON_SPEND` for an output whose key is on the chain: it would give a holder a
   false assurance.
2. **The confidentiality of the user's wallet data.** Descriptors and extended public keys link
   every address of a wallet; address lists and reports link addresses and amounts.
3. **The integrity and reproducibility of the report.** A reviewer must be able to recompute the
   same report, byte for byte, from the same inputs and facts.
4. **The reader's understanding.** Wording must not suggest more than the chain shows.
5. **The coins moved.** A migration transaction must pay what the plan says, to the user's own
   destination, at a bounded fee.
6. **A custodian's controls.** Nothing outside the policy, or without its quorums, may be written,
   and the record of what was done must be checkable.

## Adversaries and failure sources

| Threat | Effect | What this version does | What remains |
| --- | --- | --- | --- |
| Wrong or partial chain facts (a source hides a spend, a published key or a revealed script) | Levels lower than the truth | Fail-closed rule: without `history: complete`, hash-committed outputs with no positive evidence are `UNDETERMINED`. `complete` also asserts that every confirmed spend of the scanned P2PKH, P2WPKH, P2SH and P2WSH scripts is counted, and the spends of listed transactions are counted whether or not they published a key. Every raw transaction's id is recomputed; heights above the tip, entries listed twice, malformed entries, and listed transactions that contradict the unspent outputs, each other or the per-script counts refuse the whole file, with the location. The report carries the facts file's SHA-256 and tip. | The tool cannot verify offline that transactions are confirmed, in the best chain, or that a `complete` claim is true. A Merkle proof shows a transaction exists, never that another does not. `bmk-facts` writes facts from the user's own node (full mode) and adds the records of a chain-wide index (tables); cross-checking two sources is not done yet. |
| Hostile input files (descriptors, address lists, facts, signed messages) | Crash, memory exhaustion, endless run, wrong parse | Strict parsers: unknown or repeated JSON members refused (a plan, a report, the facts, a BIP 329 label, a policy or an approval that writes a member twice is refused: a reader would keep the last, where a person reads the first), nesting limited by `serde_json`, file sizes capped (facts 256 MiB, lists 64 MiB, messages 1 MiB), transactions decoded by rust-bitcoin with its allocation limits. The gap limit is capped at 100,000; derivation stops at the last unhardened index with a warning; only scripts holding unspent outputs are kept in memory. Randomized tests run the script decoder and classifier on tens of thousands of generated scripts. | A facts file that marks ever further scripts as used makes a ranged descriptor derive that far, up to the last unhardened index: a long run, not a wrong level. Coverage-guided fuzzing: the targets of the facts parser, the input parsers (Coldcard files included) and the classifier ran 20 minutes each under AddressSanitizer on 2026-12-10 (39.1, 14.7 and 22.8 million inputs), with no crash; longer and continuous runs are not done yet. |
| A secret pasted by mistake (private key material, a recovery phrase) | Secret written to a terminal, a log or a report | Extended private keys, WIF keys, Casascius mini keys and BIP 38 encrypted keys (`6P...`) are detected before parsing and refused, anywhere in an input, comment lines included, and so is an extended private key or a BIP 38 key written in pieces across line breaks or spaces, as a wrapped line leaves it, when its pieces joined are a key whose checksum holds (no address, descriptor or extended public key has that form); so is what looks like a recovery phrase where a descriptor, an extended key, an address or a signature is expected: 12 or more words in a row, a word being 3 to 12 letters of a script with case (accents composed or decomposed), 1 to 12 letters of a script without case (Japanese, Korean), or one Chinese character, the forms of the ten BIP 39 word lists; and so are 64 hexadecimal digits where an address or an extended key is expected. Letters and digits together (an address, a key, a hash) are never read as words. Error messages are fixed texts with at most a position; no parser's own message is shown, since it may quote the input; facts errors name a location, never a value. The command line repeats no text it could not use, whether or not it looks like a secret: a path it cannot open, read or write is named by its option and its rank, and a command line it cannot read is answered with the kind of the fault, the option, the position of the argument and the usage, never with the parser's own message. No program of the kit makes a file or a folder of a name that looks like private key material or a recovery phrase (`bmk`'s `--out`, `--out-dir` and `--log`, `bmk-custody`'s `--approvals`, `--log`, `--out-json` and `--out-csv`, and `bmk-api`'s and `bmk-facts`'s own paths): such a path is refused before anything is read or written, named by its option. `bmk-api` answers a method or a parameter it does not have with the ones it has, never with the name sent, and `bmk-api`, `bmk-facts` and `bmk-custody` name an argument they cannot use by its position. | Detection is by form: a phrase of fewer than 12 words, with a word longer than 12 letters, or with its Japanese or Korean words written without a space between them, is not named as a secret, nor are 64 hexadecimal digits inside a descriptor, where they are a public key; none of them is repeated either. Comment lines and the text of a signed message are prose and are not checked for a phrase. |
| Supply chain (a dependency or a binary is altered) | Anything | `Cargo.lock` pins the workspace's 103 packages (the WebAssembly module's included), all listed in it; a test fails if a networking crate enters it, another if a source file outside `bmk-sources` uses a socket API or runs another program, if `bmk-sources` runs any program but `curl` or from any file but its Esplora source, or if a library crate performs I/O. The kit's own build scripts (`bmk-cli`, `bmk-sources`, `bmk-custody`, `bmk-api`) write each program's Windows version resource and nothing for macOS or Linux ([docs/RELEASING.md](docs/RELEASING.md)). | `cargo-deny` runs in the CI on the workspace (licences, advisories, the banned networking crates), and the WebAssembly module is rebuilt there and compared byte for byte. The window (`desktop/src-tauri`) is a workspace of its own, with Tauri and a web view in its own `Cargo.lock`; `cargo-deny` reads it too (licences, sources, advisories, `desktop/src-tauri/deny.toml`), without the networking ban, which Tauri's runtime would break. `cargo-vet`, reproducible builds of the command-line tools and signed releases are not done yet: the files of 0.2.0 carry no developer certificate's signature. |
| Network observer | Linking the user's addresses | The scanner (`bmk`) opens no connection. `bmk-facts` connects only to the server named, only on this machine unless `--allow-remote` is given; a remote server is then recorded in the facts, the report warns, and the Esplora source prints a warning before it starts. The window, in a person's migration, connects only to the server the person chose, a server on another machine only once the person agreed that it sees the wallet's addresses (the window says so before anything is asked). | A remote server, or an observer of plain `http://` traffic, sees every script asked. Tor or another proxy is the user's choice: `curl` honours its proxy variables for an `https://` Esplora, but the kit resolves the name once itself, to check whether the server is on this machine. |
| Misreading the report | False assurance | `EXPOSED_ON_SPEND` is described as "no exposure found on chain"; a fixed notice says what levels do not cover; no score; `NOT_EXPOSED` is never assigned; attributes never change a level. Tests check that the tool's prose carries no word of assurance. | `bmk report-pdf` renders the report as a PDF after checking its digest, with the same levels and notice; [docs/GUIDE.md](docs/GUIDE.md) explains each level to the person who checks. |
| Consensus changes (soft fork, BIP 360 activation, new leaf versions or signature schemes) | Levels that no longer match the rules in force | The rules implemented are stated (BIP 362 0.8.1, BIP 360 0.13.0); the P2MR pre-activation flag is reported; reports carry the tool and standard versions. | Re-release when the rules change; BIP 362 itself notes that an older implementation can report `EXPOSED_AT_REST` where newer rules give another level. |

## What the tool trusts

* The facts file: that its transactions are confirmed in the best chain up to the stated tip, that
  its unspent outputs are unspent there, and that `history: complete` is true. With
  `bmk plan --accept-partial-history`, the server the facts were read from: that no transaction of
  the destination's address or key is missing from what it listed.
* Its libraries: `bitcoin` (rust-bitcoin) and the libsecp256k1 C library it wraps, `miniscript`,
  `serde_json`, `clap`; for an `https://` Esplora, the system's `curl` and its TLS library; for the
  window, Tauri and the system's web view.
* The operating system, the file system and the Rust toolchain that built it; for the custodian's
  hours, the machine's clock.
* For a migration: the user's signer, to sign only what its owner approves on it, and the user's
  node, or in the window the server chosen for the facts, to broadcast.
* For the address-check page: the host and the domain that serve it, the visitor's browser, and the
  public server the visitor picks, if any.

## What the tool never does

* Receive, derive, store or print a wallet's private key, an extended private key or a recovery
  phrase.
* Sign a transaction, or broadcast one. Two commands sign with a key that moves no coin:
  `bmk-custody`, with an approver's key, for approvals and log checkpoints, and
  `bmk-facts filter-manifest`, with a publisher's key, for a filter's manifest.
* Open a network connection from `bmk` (scan, plan, PSBTs, finalization, the check after) or from
  `bmk-api`, which only listens on this machine; send telemetry; or run another program.
  `bmk-facts` connects to the one server the user names (see below), and runs one program, `curl`,
  only for an `https://` Esplora. The page connects only to the public server the visitor picks.
* Use unconfirmed transactions, stale blocks or the mempool for a level.
* Write any file other than the paths the user gives (`--out`, `--out-dir`, `--approvals`, `--log`,
  `--cookie-file`; `bmk-facts` also keeps its index in `--index-dir`). `bmk` and `bmk-custody` write
  a report, a plan, a PSBT, a transaction or an export into a file of their own beside its path first,
  renamed over it once whole: a write cut short leaves the file that was there. `bmk-facts` writes a
  filter the same way, through a file beside it made new for that write, so that two writes never
  share it. No file or folder takes a name given that looks like private key material or a recovery
  phrase (see the table above).

## What a report cannot say

BIP 362 levels describe the chain only. A key disclosed in an unconfirmed or replaced transaction,
on a fork, in another protocol, or through an extended public key given to a third party is not
visible on chain. The user can declare the last case (`--disclosed-xpub`) and published signed
messages (`--signed-message`); the report then adds an attribute labelled as not derived from the
chain, without changing the level.

## Data at rest

The report contains addresses, amounts and key fingerprints; so do the plan, the PSBTs, the audit
log and the exports. They are the user's files: the tool does not encrypt them and keeps no copy, but for one: the window keeps a person's migration whose transaction it sent, until its check after says complete (see the window below). Labels in the report are generic (`descriptor 1`, `address list
1`); file paths are not recorded, so that a report can be shared without them.

## Sources of facts (`bmk-facts`)

* **Privacy.** An Electrum or Esplora server learns every script it is asked about, neighbour scripts
  included, and can link them into one wallet. `bmk-facts` connects only to the address given, and only to a
  loopback address unless `--allow-remote` is given; the facts then record that a remote server
  saw the scripts, and the report warns. Full mode asks the node about no script: it reads whole
  blocks. The utxo-set mode asks the node about every wallet script (`scantxoutset`).
* **Integrity.** A light-mode server could invent or hide history. Every transaction it lists is
  checked against the header of its block by a Merkle proof, a 64-byte transaction (which a proof
  cannot tell from an inner node) is refused, so is a transaction placed in a block its lock time
  keeps it out of, and the server's genesis block must be the network's. The tip the server names
  must be the block its chain holds at that height. The Esplora source does the same: each
  transaction fetched raw and checked against its txid, then against the header the server gives
  for its height (a header checked against its own hash), the height of the history and of the
  proof compared, and the tip read again at the end: a block added on top during the reading
  changes nothing (every entry above the first tip is left out), and if the tip moved, the block
  at the first tip's height must be the same, or the reading fails. A history is read page by page
  until an empty page, never cut at a page size; a page that repeats a transaction fails the
  reading. An Electrum server is sent `server.version` once per connection, as Fulcrum and
  ElectrumX require.
  On the main network, every header the kit relies on must carry work: its hash must meet its own
  target, and that target must be no easier than a floor pinned in the kit, the target of the
  retarget period that starts at block 979,776 (December 2026), at most four times easier per
  retarget after it (the most the network's rule allows), and never more than sixteen times. A
  server cannot ask less work by naming a higher height. If the network's difficulty ever fell
  below a sixteenth of the checkpoint's (its deepest fall from a peak, from May to July 2021, was
  to about 55%), the kit would refuse every reading until a release with a newer checkpoint. The
  tip must be at or above block 979,776, and its height is read from its first transaction (BIP
  34), under a Merkle proof: that height, the plan's lock time, is not the server's word. A listed
  block at or above the checkpoint counts only with the five blocks above it linked to it by their
  headers (or every block up to the tip): up to six confirmations are counted along linked work.
  What this does not close: a server with mining hardware can still make up blocks, each carrying
  at least a sixteenth of the work of a block of the checkpoint's period, and six of them for six
  confirmations; a confirmation beyond the sixth is the server's count. Going back from the
  checkpoint the floor falls fourfold per retarget period, to the network's minimum some 23
  periods (about eleven months) before it, as old blocks carried that little work: an old block
  can still be made up at little cost. It can add an output that does not exist (any transaction
  spending it is refused by every node) or show a spend, never hide an output: a server can do
  that anyway, by leaving a transaction out. On the test networks the headers' work is not
  checked: their coins have no value. Hidden history cannot be detected by a script-indexed
  source: that is why its facts are partial and give `UNDETERMINED`, never `EXPOSED_ON_SPEND`. A
  user who needs more runs the full mode against their own node.
* **Tables of a chain-wide index.** Each table is checked against the `SHA256SUMS` of its directory
  before any lookup; a record is evidence of exposure, the absence of a record is no evidence.
* **The node's watch-only wallet.** The wallet mode sends every wallet script to the user's own node
  and leaves them in a wallet there (no private key: a wallet holding keys is refused). Its
  history starts at the birthday the user gives: a transaction before it is not seen, which the
  facts state; a birthday after the node's tip is refused, since Bitcoin Core would not apply it.
  The node is trusted as in full mode; its Merkle proofs (`gettxoutproof`) are checked against its
  headers all the same.
* **Node credentials.** The utxo-set mode reads the node's RPC cookie from the file named on the
  command line, keeps it in memory for the `Authorization` header only, and never writes it to an
  error, a log or the facts (a test feeds a refused cookie and checks the error); the wallet mode
  reads it the same way. Both send every wallet script to the node, as the light mode does to its
  server; the facts record it.
* **TLS through `curl`.** The kit holds no TLS code. An `https://` Esplora is read by the system's
  `curl`, started without a shell, with `-q` first (no `.curlrc`), `--proto =https`, no redirect,
  a time limit and a size limit, and the address the kit resolved pinned with `--resolve` (the name
  is not resolved a second time). When a name gives several addresses, each is tried in turn only
  while no connection could be made; a request that reached a server is never sent to another
  address, and under the local-only default a name with any address off this machine is refused.
  Certificates are checked by `curl` against the system's
  authorities. The kit trusts that `curl`: a replaced `curl` on the user's machine sees what it
  carries, as any program of that machine could.
* **Load.** A server that answers HTTP 429 or 503 is asked again four times, waiting 1, 2, 4 and 8
  seconds, or the wait its `Retry-After` asks when that is a minute or less; then the reading fails
  and nothing is written. A `Retry-After` of more than a minute ends the reading at once, its error
  saying the wait in minutes. After such a refusal the reading spaces its next requests to that
  server by a second at least, until 30 answers in a row come without a refusal; the next refusal
  spaces them again. An Esplora server that names a tip and then does not find it (its machines at
  different heights) is asked again the same way.
* **Silence and failures in passing.** In a reading, a request that gets no whole answer in time
  (2 minutes for Esplora; for Electrum, a minute of silence or 10 minutes for one reply), whose
  connection is cut or refused by a server that had been answering, or that a gateway fails
  (HTTP 408, 502, 504, 520 to 524) is made again four times too, waiting 1, 2, 4 and 8 seconds; a
  server's own answer (a 404, a 500, an Electrum error) is not. From the node, only calls that read
  are made again, never one that starts a rescan or a scan. A long reading says where it is on the
  error output every 15 seconds. A reading from an Esplora or Electrum server stops after 4 hours
  (`bmk-facts --time-limit`), writing nothing: a server that answers slowly cannot hold it for ever.
* **Bounds.** A reply longer than 64 MiB (Electrum line, REST, RPC or Esplora answer) is refused; a
  script with more than 100,000 transactions in its history is not read whole by an Esplora reading:
  at the tip the server's counts of it and its unspent outputs, each proven, are taken, and the
  facts say so; at a past block the reading fails (full mode reads it).

## The migration (`bmk plan`, `bmk psbt`, `bmk finalize`, `bmk after`)

* **Assets.** The coins moved, their destination and the fee; the privacy of the scripts moved
  together.
* **Adversaries and failures.** A plan file altered between two steps; a signer, faulty or
  compromised, or an answer file that returns another transaction than the plan's; a destination
  descriptor that is not the user's (replaced on the machine); facts that make a destination look
  fresh when it is not; an oversized or malformed PSBT or QR answer; an observer who links the
  outputs moved in one transaction.
* **What the kit defends.** `bmk plan` refuses facts without a complete history, since only the
  whole chain proves a destination fresh, unless the user accepts a server's index of a partial
  history (`--accept-partial-history`, the window's way through a public server): then only when the
  facts come from a server asked about each script and its neighbour scripts, about exactly the
  scripts the report's scan derived, each once (a script written two ways is one: the report gives
  the distinct number where its inputs count it twice), the destination scanned as a descriptor of its own or a chain
  of one the scan was given (its addresses derived again by the scan's rule), and no
  extended public key of the destination was declared disclosed; the destination index is then past
  the last index its own chain used, within the addresses the server was asked about (the facts and
  the scan read every chain that far: one address per script holding coins past the highest used
  index, by one rule, `bmk_scan::derivation_reach`), and neither its
  address, nor another form of its key or script, nor the key itself, is in a transaction the server
  listed; the plan's context records it (`freshness`), under its digest. A destination of another
  script type than the BIP 44, 49, 84 or 86 purpose its key origin names is refused, and so is one off
  its account's receive and change chains: neither the wallet nor a restore of the seed looks for it
  there. Whatever the history, the new addresses follow the last one the destination's chain used
  (or one a descriptor of the wallet with the same keys used), never 20 or more unused addresses
  later (BIP 44's gap limit), and never one a transaction waiting in the server's mempool pays, as the
  facts say (`mempool_pays`). Each migrated script gets
  its own destination index, with no history and no published key in the facts; `tr()` and destinations that commit to a key are
  refused; every output of one script moves together; outputs of 10,000 sats or less stay (they may
  carry an inscription), and the outputs that pay the fee come last so that the first sat of each
  input stays in a new output (the plan names any input whose first sat would go to the fee). The fee is computed on an upper bound of the signed weight, under
  `--max-fee`. The plan is made only from the facts the report was computed from (the report records
  their SHA-256). The plan carries its SHA-256, and every later step refuses a plan whose digest does
  not match, one whose outputs do not pay its destination at the indexes it gives them, or one whose
  transaction spends an input it does not list. The PSBTs carry the derivations of the inputs and of
  the destination, so that a signer can show the destination as its own; an extended key below the
  master without its origin is refused before any PSBT is written, since a signer that holds the
  seed would find nothing to sign. `bmk finalize` keeps nothing of an answer but its signatures,
  verifies each against a sighash recomputed from the plan, and holds the transaction to the plan:
  its inputs, sequences and outputs, its fee under the cap and, when every input is segwit, the txid
  the plan fixed before signing. A legacy input's signature commits to no amount: its amount is
  proven by its full previous transaction, which the kit's PSBT must carry, checked against its
  txid. An answer may be the transaction the signer finalized (a Coldcard gives it back once its
  signatures are complete): it is read only as one whole transaction of at most 4,000,000 bytes,
  must be the plan's once its scriptSigs and witnesses are set aside, and only its signatures, each
  verified, are kept; the kit rebuilds its scriptSigs and witnesses from its own PSBT. Every QR
  decoder is bounded before it allocates: a UR frame is held to the PSBT limit and to fragments that
  split the message it announces, before anything of it is kept, the mixed frames kept weigh at most
  four times that message (4 MiB at least), each combining at most 1,024 fragments not yet known,
  and the message is assembled once;
  a PSBT too large for its signer's QR
  codes is still written as a file, with a warning. `bmk finalize` makes the kit's own PSBT again
  from the plan, reading only the previous transactions of the file given. `bmk after`
  holds its two reports to the plan (both of its network, the report after scanning every input the
  report before scanned, so that no migrated script goes unread), checks that the planned outputs
  arrived and are confirmed, that the spent ones are gone and the kept ones did not move, alerts on
  any later payment to a migrated script, and alerts when the planned inputs left by a transaction
  no version of the plan made while nothing pays the new addresses (exit 8, act now; 7 means wait). With BIP 329 labels,
  a transaction that links several is reported, and `--per-cluster` makes one transaction per label.
* **What it does not.** It does not sign: the signer does. `bmk` does not broadcast: the user's
  node does, or, in the window, the server the person chose for the facts. It cannot know that the destination descriptor is the user's: the signer's display of its
  own derivation is the check, on a signer that shows it. The plan's digest is a SHA-256, not a
  signature: it catches an accidental change, not someone who rewrites the plan and its digest
  (in the custodian mode, approvals sign that digest). One transaction shows that the outputs it
  spends belong together.
* **Residual risks.** From the broadcast to the confirmation, the keys of the spent outputs are in
  the mempool, as for any spend. A destination is fresh as of the facts' tip, on chain: an address
  of the same descriptor handed out elsewhere can be paid later. Under `--accept-partial-history`,
  the destination is fresh as far as the server knows: a server that leaves out a transaction of the
  destination's address or key cannot be caught by the kit (a Merkle proof shows that a listed
  transaction is in a block, never that none is missing); a full history from the user's own node
  closes that, and `bmk after` reports any payment the plan did not make. The QR formats of Keystone,
  Passport, Jade, SeedSigner and the NGRAVE ZERO follow the vendors' documentation (NGRAVE's: its
  published signing protocol), and Locker Vault's its code (not published); none has been tried on
  the devices themselves. A legacy input's scriptSig holds its signature, so no txid is fixed before
  signing; `bmk after` then finds the outputs at the txid of the finalized transaction given
  (`--finalized`), else by script and amount, all paid by one transaction at their planned places.
  A server can acknowledge a broadcast (it answers the txid, which anyone can compute, or "already
  in block chain") and relay nothing: the check after then reads a transaction that waits, and says,
  given the facts after (`--facts-after`), whether that server knows it in its mempool; broadcast it
  again, or through another server. A report after read from a partial history sees a deposit, and
  an output gone, only as far as its server does: the check says so in a note.

## Custodian mode (`bmk-custody`)

* **Assets.** The limits of the policy (amounts, fees, hours, destinations, approvers), and a record
  of what was done that can be checked.
* **Adversaries and failures.** An operator acting alone, writing PSBTs or transactions outside the
  policy; a forged or reused approval; an altered policy; a rewritten audit log; a doctored export;
  whoever controls the machine's clock.
* **What the kit defends.** A policy counts only once a quorum of its own approvers has signed the
  SHA-256 of its file. Approvals are BIP 340 signatures over a tagged hash of the policy's or the
  plan's digest, the kind signed too, so an approval of one never counts for the other. With
  `--policy`, `bmk psbt` writes no PSBT and `bmk finalize` no transaction unless the plan holds to
  every limit at the time of the run and both quorums are met; every check is printed and a refusal
  is logged. The limits bind the transactions, not what the plan says of them: each transaction's
  inputs, outputs and fee are held to the ones the plan lists, and the fee rate held to the limit is
  the one it pays, its fee over the most it can weigh once signed (its unsigned weight and each
  input's largest satisfaction, by the descriptor that gives the input's script: the bound `bmk plan`
  sets its fee by, so a signature shorter than the largest pays a little more per virtual byte), as
  well as the rate the plan states. Each line of the log carries the SHA-256 of the line before it
  and the policy's digest; checkpoints signed by an approver vouch for everything before them, and
  `bmk-custody log-verify` names the first line that breaks the chain. No writer appends a line
  whose time is before the last line's (a clock set back, or a line written by a clock set ahead):
  it writes nothing and says so, since such a line would break the log for good, and the time is
  never changed to hide it. No writer appends to a log whose last line lost its line break either:
  the line would merge with it. `bmk-custody` refuses an option its subcommand does not take (a
  misspelt `--log` would run a check that logs nothing), and `export` writes its files only once its
  log line can be appended. An approver's name holds 1 to 64 characters and no control character,
  since `check` prints it to a terminal. The log is made readable by
  its owner only, and each program of the kit that appends to it (`bmk`, `bmk-custody`, `bmk-api`,
  the window) holds an exclusive lock on the file from its reading to its append, so that two of them
  logging at once chain their lines. An export's JSON carries its own digest, every CSV row the
  plan's digest and the log's head, which must verify, and no CSV field can be read as a spreadsheet
  formula: one that starts with `=`, `+`, `-`, `@`, a tab or a carriage return (OWASP's list), or
  with white space before a formula, takes an apostrophe, and one that holds a comma, a semicolon or
  a tab is quoted. An approver's secret key is read from a file only its
  owner can read (refused otherwise, and above 1 KiB, which no key file reaches), never printed,
  and moves no coin; the key, the file's bytes and the key pair of each signature are overwritten
  once used (`zeroize` and the secp256k1 library's erasure: the compiler may still have copied the
  bytes, so this lowers the exposure, it does not make memory secret). A check repeats nothing of a
  plan it cannot read as a network name or a descriptor, and a check at a time the caller chose
  (`--at`, `at`) logs that time. `bmk` verifies approvals with public keys only.
* **What it does not.** A policy lists its own approvers, so their signatures prove only that
  whoever wrote it agreed: the set of approvers, or the policy's digest, must be known out of band
  (the log records the digest in force at each entry, and `log-verify` lists every change). Without
  `--policy`, nothing of the custodian mode runs: the gate binds the runs that ask for it, and the
  custodian's procedures must make every run ask. The log is alteration detectable, not
  unalterable: whoever holds the file can rewrite it whole from some line on; checkpoints signed by
  other approvers, and heads published elsewhere, are what show such a rewrite (an external
  anchoring is not built yet). The hours are checked against the machine's clock. A line written
  while the clock was set ahead stops every later writer until the clock passes its time: the
  custodian then starts a new log, and the old one still verifies.
* **Residual risks.** A quorum of approvers acting together can approve any plan within the policy,
  and sign a new policy. Approver keys on disk are their owners' to protect. The digests of an
  export are SHA-256, not signatures.

## The local API (`bmk-api`)

* **Assets.** The same as the command line's, the audit log when the server is started with
  `--log`, and the cookie.
* **Adversaries and failures.** Another host calling it; another user of the machine, who can
  connect to its loopback address (only the cookie's holder can call it); a process of the same
  user, who can read the cookie; oversized or slow requests.
* **What the kit defends.** It listens on a loopback address (any other is refused at start) or on a
  Unix socket readable by its owner only, and drops a connection from any other address. HTTP basic
  authentication by a cookie of 32 random bytes, written at each start into a file only its owner
  can read, as Bitcoin Core does. It connects nowhere and runs no program (a test checks its
  sources), never holds a key and never broadcasts. A call computes and returns what the command
  line would on the same texts; the one state it changes is the audit log, and a call whose events
  cannot be appended to it returns nothing. One request per connection, headers of 16 KiB and bodies of 300 MiB at most, 60 seconds to send the whole
  request however slowly it comes. A larger body is refused from its headers, before it is read;
  the cookie is checked from the headers too, compared in time that does not depend on where it
  differs, and the body of a client without it is never kept: up to 64 KiB is read and dropped, so
  that the client reads its 401, and a larger one is not read at all. With the cookie, a request that
  names an `Origin` (only a page in a browser sends one), or on the loopback address a `Host` other
  than `localhost`, `127.0.0.1` or `[::1]` (a page rebound to 127.0.0.1 gives its own name), is
  refused with 403 in the same way: the cookie is not the one barrier against a page. The address or
  the socket is bound before the cookie is written, so a second server started on those of a running
  one stops without replacing its cookie. Each connection is read in a thread
  of its own, at most 32 at once: a connection that sends nothing, or slowly, holds no other, and a
  thread gives its place back when it ends, by a panic too; the calls are answered one at a time,
  and one that stops on a defect of the kit answers -32603 and writes nothing.
* **What it does not.** It does not tell apart the processes of the same user: any of them can read
  the cookie and call the API.
* **Residual risks.** Any user of the machine, not only its owner, can open connections to the
  loopback address without the cookie: past 32 at once, a new connection is closed unanswered until
  one of them ends (60 seconds at most each), a local denial of service; the Unix socket
  (`--socket`), readable by its owner only, is not open to it. A slow or large call of the owner's
  delays the next. Without `/dev/urandom` the cookie file must be made by the user.

## The kit's window (`desktop/`)

* **Assets.** The files the person or the custodian opens and saves, the audit log the custodian
  chose, the wallet's public descriptors, and, in a person's migration, which addresses belong to
  the wallet (what the server chosen learns, and what the migration kept until it is complete
  holds).
* **Adversaries and failures.** The content of an opened file, read as code; the page reaching the
  network or another program; a secret pasted by mistake; the server chosen for the facts, which
  sees the addresses, can leave out or invent history, and can refuse or misreport a broadcast.
* **What the kit defends.** The window holds no key: approvals and checkpoints are signed with
  `bmk-custody`, transactions on the signers. Its page calls the kit through commands of its own
  (`rpc`, `choose_log`, `save_text`, `save_bytes`, and for a person's migration `wallet`, `facts`,
  `addresses`, `report_pdf`, `broadcast`), answered in the same process. The wallet is read on this
  computer by the kit's parsers; private key material is refused before it is read wherever it is
  written, comment lines included, and what looks like a recovery phrase outside the comments, which
  are prose, as the kit's parsers read them; whatever a parser refuses as a secret is refused as one;
  the field is emptied and the text never repeated. The custodian mode connects nowhere. In a
  person's migration the window connects to one server only, the one the person
  chose for the facts: a public Esplora (mempool.space by default, blockstream.info as the second
  choice) once the person agreed, on a screen that says so first, that it sees the wallet's
  addresses and can link them; or the person's own Esplora or Electrum server, on this computer
  unless the person agrees to one elsewhere. The reading is the kit's own (`bmk-sources`: the
  standard library's sockets for `http://`, the system's `curl` for `https://`, every listed
  transaction checked against its block by a Merkle proof and, on the main network, each block
  against the work of the kit's floor, the genesis block and the tip checked),
  and the facts record the server. A finalized transaction is sent to that same server and no
  other (`POST /tx` through the system's `curl`, run without a shell, `-q`, one protocol, no
  redirect, bounded, the resolved addresses pinned; or the Electrum server's broadcast method),
  only once the person confirms it in the window, and the txid the server answers must be the
  transaction's own. Just before, the server's tip is read again: a transaction whose lock time (the
  tip the chain data of its plan were read at, which the plan shows) is above it is not sent, and
  the window names both blocks. One file of the window runs a program, `curl`, and none opens a
  socket itself (a test checks its sources). Its CSP allows its own files and its commands only, no
  inline script or style; everything it shows is set as text, never read as HTML. What a server
  writes in an error or a refusal is never the window's own sentence: the sentence says the status,
  and the server's words are folded apart under "What the server said", marked as the server's
  (markup is not shown at all), since a server that lies can write there what it wants a person to
  do. A fee rate is read from the text typed, a comma as the decimal separator, never from a web
  view's number field; amounts are written 50 000 sats, a narrow space between the groups of digits,
  never a comma or a point that a reader could take for a decimal one. A field of the plan changed
  after the plan was made is named on the plan and before the signer; once a transaction of the plan
  is sent, its form stays as it was made, and only Raise the fee makes it again, keeping what was
  sent. Its rights are Tauri's core defaults and no plugin's. It writes files only where the person
  saves, and to the audit log the custodian chose. A person's migration whose transaction it sent is
  kept in the web view's storage of the app until its check after says complete, so that
  closing the window loses neither the check of the arrival nor a raise of the fee: public data only
  (the wallet's public descriptors, the server and the agreement to it, the chain data, the reports,
  the plans, the transactions sent), never a key nor any other answer of the signer; erased then, or
  by "Forget it", and by nothing else: until then no other wallet or network is read, and a reading
  of the chain is the migration's check after, which leaves its plan, the transactions sent and the
  chain data read before as they are.
* **What it does not.** It shows what the kit answers, so what it shows is only as good as the files
  opened and the server read; the policy's approvers must still be known by other means
  ([docs/CUSTODY.md](docs/CUSTODY.md)), and the log's head published elsewhere. It does not hide
  the person's network address from the server chosen (Tor or a VPN is the person's choice).
* **Residual risks.** A public server sees the wallet's addresses, the transaction broadcast and the
  address that asks, and can link them; a server can leave a transaction out, so a destination
  proven fresh by its index is fresh as far as it knows (see the migration above). A server that
  claims a broadcast it did not make is caught at the check after (the chain read again) unless it
  makes up the blocks too: on the main network, six blocks of the work the kit's floor asks for six
  confirmations (see the sources of facts above); reading the chain again from another server, or
  from one's own node, closes that. While a migration is kept, a program of the same user, or
  whoever reads that user's files, can read in the web view's storage which addresses belong to the
  wallet and what they hold; never a key. A recovery phrase written on comment lines is prose by the
  rule above, as for the kit's parsers: it is not refused, and stays in the field until the person
  clears it; it is never kept, sent or repeated. The window's builds are not signed yet (see
  [docs/RELEASING.md](docs/RELEASING.md)). It relies on Tauri and the system's web view.

## The address-check page (`web/`, btcmigrationkit.com)

* **Assets.** The visitor's addresses (who checks which addresses, and that they belong together),
  the correctness of what the page says, and any secret a visitor pastes by mistake.
* **Adversaries and failures.** The public server the visitor picks, which sees the addresses and
  could hide or invent history; an observer of the network; whoever controls the host or the
  domain; a visitor who pastes a private key or a recovery phrase.
* **What the kit defends.** By default the page reads the addresses alone and sends nothing (the
  smoke test checks that no request leaves). A server is asked only after the visitor picks one of
  the public Esplora servers the page lists and ticks that it will see the addresses; the page's
  Content-Security-Policy opens its own files and those servers only, and nothing is loaded from
  elsewhere. The module's SHA-256 is checked by the page before it runs. The facts it reads are
  always partial, so a hash-committed output without evidence stays `UNDETERMINED`, never
  `EXPOSED_ON_SPEND`; everything is read at one tip and the tip read again. The tip is checked as
  the kit's sources check it: the block the server's chain holds at its height must be that tip, and
  on the main network its header must carry the work the network asks there (the kit's checkpoint
  and floor, the same numbers), the tip must be at or above the checkpoint, and its first
  transaction must state its height (BIP 34) under a Merkle proof. A block that arrives on top
  during the reading changes nothing (whatever is above the first tip is left out), unless it
  touches an address read, whose statistics may count it: that reading concludes nothing, as one
  whose chain changed at or below the first tip, or an answer that cannot be read; an address the
  server refuses is left out and
  shown from the address alone; the module's facts parser recomputes every raw transaction's id. A
  private key or a recovery phrase is refused, not repeated and not kept in the field. The site is
  built from this repository, reproducibly (`node web/build.mjs --check`), with a manifest of every
  file's SHA-256, and published from `main` only once every CI job passed on the same commit.
* **What it does not.** It does not hide the addresses from the server picked: that server sees
  them, the visitor's IP address, when they were checked and that they were checked together. It
  does not check that a transaction or an unspent output the server lists is in a block (no Merkle
  proof for them in the page, only for the tip's first transaction): a server can invent a
  transaction showing a key, which overstates a level, or hide history, which leaves it
  `UNDETERMINED`; the page says so in its sixteen languages. A server with mining hardware can still
  make up a tip that carries the floor's work. The SHA-256 check guards the module against a mismatch with its page,
  not against a page and a module replaced together by whoever controls the host or the domain.
* **Residual risks.** Trust in the host and the domain, which a visitor can lower by building the
  site and comparing it with the published `manifest.json`; the server's logs; the visitor's browser
  and its extensions.

## Open items

* Continuous fuzzing (bounded runs only so far: 20 minutes per target, `fuzz/`).
* Reproducible, signed builds of the command-line tools and of the window: the files of 0.2.0 are
  built by the release workflow from the tag, attested by GitHub, and carry no developer
  certificate's signature (the maintainer signs their `SHA256SUMS`).
* Cross-checking two sources of facts; an external anchoring of the audit log's head.
* Reading the chain again from a second server for the check after, so that a server that keeps a
  broadcast for itself and makes up the blocks that confirm it is caught without a node of one's
  own.
* The signers tried on the devices themselves (Coldcard, Keystone, Passport, Jade, SeedSigner, Krux,
  NGRAVE ZERO, Locker Vault): what each reads and gives back is taken from its maker's documentation
  or its code. No emulator of the NGRAVE ZERO is published.
