# Migration and custodian mode in detail

What each step checks. The guides to follow are [Migrating your outputs](../MIGRATING.md) and
[Custodian mode](../CUSTODY.md).

## Migrating

From the report of a scan, the kit plans the migration of the outputs whose key is visible, writes
the unsigned transactions for the person's own signers, checks what the signers return, and checks
the result on chain. It never holds a key.

### 1. Plan

Choose what moves, to which fresh address, at what fee.

```
bmk plan --report report.json --facts facts.json --network bitcoin \
  --descriptor 'wpkh([fp/84h/0h/0h]xpub.../<0;1>/*)' \
  --destination 'wpkh([fp/84h/0h/1h]xpub.../0/*)' --fee-rate 4 --max-fee 20000 --out plan.json
```

`bmk plan` (crate `bmk-plan`): outputs at `EXPOSED_AT_REST` first, then `UNDETERMINED`, scripts by
value, every output of a script together; outputs at `EXPOSED_ON_SPEND`, small ones (10,000 sats or
less, which may carry an inscription) and those no descriptor derives stay. One fresh destination
per migrated script, from a ranged hash-committed descriptor the same scan derived; `tr()` is
refused, since a Taproot output shows its key once paid. Freshness comes from the facts: a
complete history, no history and no published key at each index taken. The fee is computed on
an upper bound of the signed weight, under a cap; the largest output pays it, the next ones what
it cannot, and the outputs that pay come last, so that the first sat of each input (where an
inscription sits) stays in a new output. A wallet too large for one transaction a node relays
(400,000 weight units) gets several. Each transaction's lock time is the facts' tip height, as
wallets set it. BIP 329 labels give clusters: a transaction that links several is reported, and
`--per-cluster` makes one transaction per cluster. The plan is JSON with its SHA-256.

### 2. Write the PSBTs

The unsigned transactions for your signer.

```
bmk psbt --plan plan.json --prev-txs prev.txt --signer coldcard-q --out-dir psbt/
```

`bmk psbt` (crates `bmk-psbt`, `bmk-transport`): PSBT version 0 by default (Bitcoin Core 32
writes version 2, which part of the signers do not read), the full previous transaction of every
input but a Taproot one so that the signer can prove each amount, the derivations of the inputs
and of the destination; base64 and the QR parts the signer reads (UR `crypto-psbt` or BBQr).
Every QR decoder is bounded before it allocates.

### 3. Sign and finalize

Sign `psbt/tx-0.psbt` (or its QR parts) on the signer, then verify what it returns.

```
bmk finalize --plan plan.json --psbt psbt/tx-0.psbt --answer signed.psbt --out tx.hex
```

`bmk finalize` (crate `bmk-finalize`): nothing of an answer is kept but its signatures, each
verified against a sighash recomputed from the plan, multisig included; then the transaction is
held to the plan before anything is broadcast: once its scriptSigs and witnesses are set aside it
is the plan's unsigned transaction (inputs, sequences, outputs), its fee is under the cap, and,
when every input is segwit, its txid is the one the plan fixed before signing (a P2SH-wrapped
input counted with the push of its redeem script; a legacy input's scriptSig holds its signature,
so no txid is fixed then, and `bmk after` finds its outputs by script and amount).

### 4. Broadcast and check

Broadcast `tx.hex` through a public server's broadcast page, or from your own node (the kit's
window sends the transaction it finalized through the server it read, once you confirm).

Once it is confirmed, check the result on chain.

```
bmk after --plan plan.json --before report.json --after report-after.json
```

`bmk after`: the planned outputs arrived and are confirmed, the spent ones are gone, the kept ones
did not move, the totals per level before and after, and an alert for any payment to a migrated
script.

### Vectors and what is left

* End-to-end vectors: `vectors/migration/`, thirteen cases from the facts to the check
  after the migration (P2WPKH, P2PKH, P2SH-P2WPKH, P2TR, 2-of-3 P2WSH, and the refusals), replayed
  byte for byte by the tests, checked against the reference implementation of BIP 362 in the CI,
  and against Bitcoin Core in the regtest bench (its own finalizer, and as a software signer).
* Not yet: the signer bench on real devices (Coldcard, Keystone, Passport, Jade, SeedSigner, Krux,
  NGRAVE ZERO, Locker Vault).

## Custodian mode

For a custodian, the migration runs under a policy and leaves a trail (crate `bmk-custody`).

Print an approver's x-only key, for the policy.

```
bmk-custody pubkey --secret-key-file approver.key
```

Approve the policy.

```
bmk-custody approve --policy policy.json --secret-key-file approver.key --approvals approvals.jsonl
```

Approve a plan.

```
bmk-custody approve --plan plan.json --secret-key-file approver.key --approvals approvals.jsonl
```

Write the PSBTs under the policy.

```
bmk psbt ... --policy policy.json --approvals approvals.jsonl --log audit.log
```

Finalize under the policy.

```
bmk finalize ... --policy policy.json --approvals approvals.jsonl --log audit.log
```

Sign a checkpoint of the audit log.

```
bmk-custody log-checkpoint --log audit.log --policy policy.json --secret-key-file approver.key
```

Verify the log.

```
bmk-custody log-verify --log audit.log --policy policy.json
```

Export the batch.

```
bmk-custody export --plan plan.json --before report.json --after report-after.json --policy policy.json \
  --log audit.log --out-json export.json --out-csv export.csv
```

### The policy

**The policy** (`custody-policy/1`, JSON, which the kit already reads: a policy is not worth a
second parser in a tool meant to be audited): the network, the most
one transaction and one batch may move, the highest fee rate and fee, the hours a plan may run
(`Mon-Fri 08:00-18:00`, UTC), the destination descriptors allowed, and the approvers (a name and an
x-only key each) with two quorums: one for the policy itself, one for each plan. Every member is
required, no other is read, and none may be written twice. The policy counts only once a quorum of its own approvers has signed
the SHA-256 of its file; who those approvers are must be known out of band, since a policy cannot
vouch for itself: the log records the digest of the policy in force at each entry, so a change of
policy shows.

### Approvals

**Approvals**: BIP 340 signatures over a tagged hash of the policy's or the plan's digest, the
kind signed too, so an approval of one never counts for the other. `bmk-custody approve` signs
with an approver's key (32 bytes of hex in a file only its owner can read); never a wallet key.

### The gate

**The gate**: with `--policy`, `bmk psbt` writes no PSBT and `bmk finalize` no transaction unless
the plan holds to every limit, at the time of the run, and both quorums are met; every check is
printed, and a refusal is logged. The limits bind the transactions: the fee rate held is the one
each pays, its fee over the most it can weigh once signed. `bmk` itself still holds no key: it only verifies signatures.

### The log

**The log**: JSON lines appended only, each with the SHA-256 of the line before it and the
policy's digest; checkpoints signed by an approver vouch for everything before them;
`bmk-custody log-verify` redoes the chain and names the first line that breaks it. The log is made
readable by its owner only, and each program of the kit appends to it under an exclusive lock on
the file, so that two of them logging at once chain their lines. The word is
"alteration detectable", not "unalterable": whoever holds the file can rewrite it whole from some
line on; a checkpoint signed by someone else, or a head published elsewhere, is what shows it.

### The local API

**The local API** (`bmk-api`): JSON-RPC 2.0 over HTTP on a loopback address
(`--listen 127.0.0.1:PORT`) or a Unix socket (`--socket PATH`), with HTTP basic authentication by
a cookie the server writes at each start (`__cookie__:<64 hex>`, readable by its owner only), as
Bitcoin Core does. Its methods are the command line's (`scan`, `plan`, `psbt`, `finalize`,
`after`, `custody_policy`, `custody_check`, `log_verify`, `custody_export`, and `getinfo`), on the
texts the command line would read
from its files, through the same code (crate `bmk-ops`): the whole migration of the end-to-end vectors
through the API gives their outputs byte for byte. `psbt` and `finalize` take the custodian's
policy and approvals as the command line does. Read-only unless the server is started with
`--log`; it then appends the custodian's events, refusals included, to that log and to nothing
else, and a call whose events cannot be appended returns nothing (error -32005), as `bmk` then
writes nothing. It connects nowhere. Schema: `schema/bmk-api-1.json` (OpenRPC).

### Exports for reporting

**Exports for reporting**: one batch as JSON (`custody-export/1`) and CSV, each output moved
(its level before, its destination and, with the report after, where it arrived and with how many
confirmations) and each output kept with its reason, the totals per level before and after, the
check after the migration, the digests of the policy, the plan and the reports, and the head of
the audit log, which must verify; the JSON carries its own digest, every CSV row the plan's digest
and the log's head, and no CSV field can be read as a spreadsheet formula. The export is logged.
Through the API: `custody_export`.

### The window

**The window** (`desktop/`): the custodian mode step by step in a desktop window (Tauri):
the policy and its approvers, the plan opened or made and held to the policy, the PSBTs as files
or animated QR codes for eleven signers, the signers' answers finalized, the check after, the
export, and the audit log read entry by entry. Every step is a call of the local API, made in
the window's own process with the audit log the custodian opens; in this mode the window holds no
key and connects nowhere. See [desktop/README.md](../../desktop/README.md).

* Not yet: signed builds of the window; a pilot with a custodian.
