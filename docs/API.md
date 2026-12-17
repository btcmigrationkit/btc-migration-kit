# The local API

`bmk-api` serves the kit's functions to software on the same machine: JSON-RPC 2.0 over HTTP/1.1,
with the parameters by name. The methods are the command line's, on the texts it would read from its
files, through the same code: the same inputs give the same bytes. The machine-readable description
is [schema/bmk-api-1.json](../schema/bmk-api-1.json) (OpenRPC); this page follows it.

## Starting the server

```
bmk-api --listen 127.0.0.1:8339 --cookie-file ~/.bmk/api.cookie
bmk-api --socket ~/.bmk/api.sock --cookie-file ~/.bmk/api.cookie --log audit.log
```

* `--listen` takes a loopback address only (`127.0.0.1` or `::1`; port 0 picks a free one);
  `--socket` a Unix socket, made readable by its owner only, whose path takes at most 103 bytes on
  macOS and 107 on Linux (a longer one is refused at start, before the cookie is written). The
  address bound is printed as `listening on <address>`.
* `--cookie-file`: at each start the server writes `__cookie__:<64 hex>` (32 random bytes) there,
  readable by its owner only. A client sends it with HTTP basic authentication, as for Bitcoin Core:
  `Authorization: Basic base64(__cookie__:<hex>)`. Where `/dev/urandom` is missing, the file must
  exist and hold `user:secret`.
* `--log`: the custodian's audit log. Without it the server writes nothing; with it, it appends the
  custodian's events (checks, refusals included, PSBTs written, transactions finalized, exports) to
  that file and to no other, and `psbt` and `finalize` go only with a `policy` and its approvals:
  a call without one is refused (-32002) and writes nothing, as `bmk psbt --log` without `--policy`
  is. A log it makes is readable by its owner only, and a call that writes to it holds an exclusive
  lock on the file from its reading to its append, as `bmk` and `bmk-custody` do: two programs that
  log at once chain their lines. A call that does not log (`getinfo`, `scan`, `plan`, `after`) does
  not wait for that lock. The log is read up to 64 MiB, as every program of the kit reads it.
* `--policy FILE`: the custodian's policy (custody-policy/1), read and checked at start (exit 2
  otherwise). Every call is then held to it: a call without `policy` is held to the server's, and one
  that gives another policy is refused (-32002).
* The cookie file is left in place when the server stops (no signal is caught: that would take
  `unsafe` code or one more dependency in an audited tool). It opens nothing once the server is
  gone, and the next start writes a new one.

One request per connection, `POST /`, headers of 16 KiB and bodies of 300 MiB at most. The server
connects nowhere and runs no program. A request that names an `Origin` is refused with 403 (no page in
a browser is a client of this API), and so, on the loopback address, is one whose `Host` is not
`localhost`, `127.0.0.1` or `[::1]`, with or without a port: the name a page rebound to 127.0.0.1
would give. `curl` and the usual HTTP libraries send `Host: 127.0.0.1:PORT` and no `Origin`.

```
curl -s --user "$(cat ~/.bmk/api.cookie)" -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"getinfo"}' http://127.0.0.1:8339/
```

## Errors

A refusal of the kit has the code `-32000` minus the exit code `bmk` would give, and its message:

| Code | Meaning |
| --- | --- |
| -32002 | usage error; with `--log`, `psbt` or `finalize` without a policy, or a policy other than the server's (`--policy`) |
| -32003 | an input refused |
| -32004 | the facts refused, or of another network |
| -32005 | the audit log could not be read or written: the call returns nothing |
| -32007 | a check before or after the broadcast failed, or the custodian's policy refused the plan |
| -32700, -32600, -32601, -32602 | not JSON, not a JSON-RPC 2.0 request, no such method, a parameter missing, unknown or of another type |
| -32603 | the call stopped on a defect of the kit: nothing written, the server goes on |

A request without an `id` is a notification (JSON-RPC 2.0): it is done, and answered `204 No
Content` without a body. An `id` that is an object, a list or a boolean is an invalid request
(-32600, id null) and the call is not made; a text, a number or null is echoed.

A method or a parameter the API does not have is answered with the ones it has, never with the name
sent: a program may have filled it with any text, a secret typed in the wrong place included. A
plan, a report or the facts sent as a text that writes a member twice in one object is refused
(-32003 or -32004): a reader would keep the last of the two, where a person reads the first.

## Methods

### `getinfo`

The kit's name, version, the BIP 362 and BIP 360 versions it implements, its methods, and whether this server appends to an audit log.

No parameter.

Result: an object.

### `scan`

bmk scan: the report of the outputs of descriptors, extended public keys or address lists under BIP 362, from a facts document.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `network` | yes | text | bitcoin, testnet, testnet4, signet or regtest. |
| `descriptors` | no | list of texts |  |
| `descriptor_files` | no | list of texts | Texts of descriptor files. |
| `xpubs` | no | list of texts |  |
| `address_lists` | no | list of texts | Texts of address lists. |
| `gap_limit` | no | integer | Default 20. |
| `disclosed_xpubs` | no | list of texts |  |
| `signed_messages` | no | list of texts | Armored BIP 137 messages. |
| `facts` | yes | text | The facts file's exact text (chain-facts/1); the report records its SHA-256. |

Result: an object with `report`.

### `plan`

bmk plan: the migration plan from a report and the facts it was computed from.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `network` | yes | text |  |
| `report` | yes | text | The report's text. |
| `facts` | yes | text | The facts' text; a complete history, or a partial one with accept_partial_history. |
| `descriptors` | yes | list of texts | The wallet's public descriptors. |
| `destination` | yes | text | A ranged hash-committed descriptor the same scan derived. |
| `fee_rate` | yes | number | sat/vB, a whole number or a decimal of at most three places (0.5), at least 0.1, the lowest rate Bitcoin Core relays by default since 29.1. |
| `max_fee` | yes | integer | sats per transaction. |
| `per_cluster` | no | true or false |  |
| `include_small` | no | true or false |  |
| `labels` | no | text | A BIP 329 labels file's text. |
| `accept_partial_history` | no | true or false | Accept facts with a partial history (a server's index, read with the neighbour scripts) as proof that the destination is fresh, as bmk plan --accept-partial-history does; a server can leave a transaction out. |
| `keep_undetermined` | no | true or false | Keep where they are the outputs at UNDETERMINED (every output of a script all of whose outputs are at that level), each listed in the plan's kept with the reason undetermined: read from a server's partial history, a coin just migrated reads so. The app sets it by default on a partial history; bmk plan does with --keep-undetermined. |
| `earlier_plans` | no | list of texts | The texts of the plans of this migration made before, when it is made again once a transaction was sent (a fee bump, or the rest of a plan): every output on an address a transaction of these plans pays stays where it is, listed in the plan's kept with the reason paid_by_this_migration. Read from a server's partial history, the outputs the migration paid are UNDETERMINED like any other, and would otherwise move again. Each must hold its digest and be of the same network. The app gives every version it made. |

Result: an object with `plan`, `digest`, `transactions`, `moving`, `kept`, `warnings`, `freshness`.

### `psbt`

bmk psbt: the PSBT of each transaction of a plan for a signer, with its QR parts.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `plan` | yes | text |  |
| `prev_txs` | no | text | The previous transactions, one hex transaction per line. |
| `facts` | no | text | The chain facts the plan was made from, their file's text: the previous transactions they list are taken from them, each held to its txid; with prev_txs too, both are read. |
| `signer` | yes | text | coldcard-q, coldcard-mk4, keystone-3-pro, passport, jade, seedsigner, krux, ngrave-zero, sparrow, bitcoin-core or locker-vault. |
| `policy` | no | text | A custodian's policy (custody-policy/1), its file's exact text: the call returns nothing unless the plan holds to it and both quorums are met. |
| `approvals` | no | text | The approvals file's text (lines of bmk-custody approve); required with policy. |

Result: an object with `signer`, `psbts`.

### `finalize`

bmk finalize: the signers' answers verified and the finalized transaction held to the plan.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `plan` | yes | text |  |
| `transaction` | no | integer | Default 0. |
| `psbt` | yes | text | The PSBT bmk psbt wrote for it, base64: made again from the plan, it lends only the previous transactions it carries; its signatures and final fields are never read. |
| `answers` | yes | list of texts | The signers' answers: a PSBT in base64 or hex, the transaction a signer finalized in hex, or UR or BBQr parts one per line. |
| `policy` | no | text | A custodian's policy (custody-policy/1), its file's exact text: the call returns nothing unless the plan holds to it and both quorums are met. |
| `approvals` | no | text | The approvals file's text (lines of bmk-custody approve); required with policy. |

Result: an object with `txid`, `hex`, `checks`, `signatures`, `ignored`.

### `after`

bmk after: the check after the migration, from the reports before and after it.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `plan` | yes | text |  |
| `before` | yes | text |  |
| `after` | yes | text | The report after, of the same wallet: of the plan's network, scanning every input the report before scanned (else refused, -32003). |
| `min_confirmations` | no | integer | Default 6; from 1 to 10,000 (another number is an invalid parameter, -32602). |
| `earlier_plans` | no | list of texts | The texts of the plans this one was made again from, newest first: the migration is then checked across its versions. Each transaction counts in whichever of its versions arrived; the outputs it spends must be gone, and those another version spends unless the newest plan keeps them; complete when each transaction arrived in one of its versions, confirmed enough, and nothing else moved. A version replaced by one that arrived is named, output by output (a planned output was replaced). |
| `finalized` | no | list of texts | The transactions bmk finalize wrote, in hex: each fixes the txid of the planned transaction whose inputs it spends (a transaction with a legacy input has none before signing). |
| `facts_after` | no | text | The text of the facts the report after was computed from: for a transaction still waiting, the answer notes whether their server knows it in its mempool; a planned transaction they show confirmed counts as arrived at its block even once its outputs were spent since. |

Result: an object with `ok`, `alert`, `checks`, `levels`, `deposits_on_migrated_scripts`, `spent_elsewhere`, `transactions`, `notes`.

### `custody_policy`

A custodian's policy read and checked: its digest, network, limits, hours, allowed destinations and approvers, and whether the approvals given meet its own quorum.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `policy` | yes | text | The policy file's exact text. |
| `approvals` | no | text | The approvals file's text. |

Result: an object with `digest`, `network`, `limits`, `allowed_destinations`, `approvers`, `policy_quorum`, `plan_quorum_needed`.

### `custody_check`

bmk-custody check: a plan held to a custodian's policy with the approvals given; logged when the server keeps a log.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `policy` | yes | text |  |
| `approvals` | yes | text |  |
| `plan` | yes | text |  |
| `at` | no | integer | A Unix time; default now. |

Result: an object with `ok`, `plan_digest`, `policy_digest`, `checks`, `policy_quorum`, `plan_quorum`.

### `log_verify`

bmk-custody log-verify, on the server's audit log.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `policy` | yes | text | The policy whose approvers may sign checkpoints. |

Result: an object with `ok`, `entries`, `events`, `head`, `checkpoints`, `policies`, `problems`.

### `custody_export`

bmk-custody export: one batch for reporting, as JSON (custody-export/1) and CSV, tied to the head of the server's audit log, which must verify; the export is logged.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `plan` | yes | text |  |
| `before` | yes | text | The report the plan was made from. |
| `after` | no | text | The report after the migration, held to the plan and the report before as by after. |
| `min_confirmations` | no | integer | Default 6; from 1 to 10,000. |
| `earlier_plans` | no | list of texts | The texts of the plans this one was made again from, newest first, as after takes them: each transaction counts in whichever of its versions arrived. |
| `policy` | yes | text | The policy whose approvers sign the log's checkpoints. |

Result: an object with `json`, `csv`, `digest`.
