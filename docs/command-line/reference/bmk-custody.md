# bmk-custody

`bmk-custody` is the custodian's command: the approvers' public keys, their approvals of a policy
and of each plan, the check of a plan against the policy, the audit log's checkpoints and its
verification, and the exports of a batch. The key it reads is an approver's, never a wallet's: an
approval moves nothing, it lets `bmk psbt` and `bmk finalize` go on under the policy. The guide is
[Custodian mode](../../CUSTODY.md). Below is its usage, as written at the head of its source.

## `bmk-custody`

```text
  bmk-custody pubkey --secret-key-file KEY
  bmk-custody approve (--policy FILE | --plan FILE) --secret-key-file KEY [--approvals FILE]
  bmk-custody check --policy FILE --approvals FILE --plan FILE [--at UNIX] [--log FILE]
  bmk-custody log-checkpoint --log FILE --policy FILE --secret-key-file KEY
  bmk-custody log-verify --log FILE --policy FILE
  bmk-custody export --plan FILE --before FILE [--after FILE [--min-confirmations N]]
                     [--earlier-plan FILE ...] --policy FILE --log FILE --out-json FILE --out-csv FILE

The key it reads is an approver's (32 bytes of hex in a file only its owner can read), never a
wallet's: approving a plan moves nothing, it lets `bmk psbt` and `bmk finalize` go on. Exit
codes: 0 done or held; 2 usage; 3 an input refused (a clock before 1970 among them); 5 a file
or the standard output could not be written; 7 a check of the policy, a quorum or the log failed.
```

## `bmk-custody pubkey`

Prints the public key of an approver's secret key, for whoever writes the policy. The key file holds
64 hex characters and only its owner may read it (`chmod 600`; any other mode is refused).

```
bmk-custody pubkey --secret-key-file approver.key
```

## `bmk-custody approve`

Signs the policy, or a plan, with an approver's key, and appends the approval to the approvals file.
A policy counts once `policy_quorum` approvers have signed it; a plan goes on once `plan_quorum`
have.

```
bmk-custody approve --policy policy.json --secret-key-file approver.key --approvals approvals.jsonl
bmk-custody approve --plan plan.json --secret-key-file approver.key --approvals approvals.jsonl
```

## `bmk-custody check`

Prints every check of the policy for a plan (limits, hours, destinations) and both quorums, and
appends the result to the log when `--log` is given. `--at` checks the hours at another time than the
machine's clock (a Unix time).

```
bmk-custody check --policy policy.json --approvals approvals.jsonl --plan plan.json --log audit.log
```

## `bmk-custody log-checkpoint`

An approver vouches for the log up to its last line: a signed checkpoint appended to it.

```
bmk-custody log-checkpoint --log audit.log --policy policy.json --secret-key-file approver.key
```

## `bmk-custody log-verify`

Redoes the chain of the log, checks its checkpoints, names the first line that breaks it, and
prints its head: publish the head somewhere else to make a rewrite of the whole file show.

```
bmk-custody log-verify --log audit.log --policy policy.json
```

## `bmk-custody export`

The batch for reporting, once confirmed and the wallet scanned again: a JSON document
(`custody-export/1`) and a CSV with one row per output, both tied to the log's head. The export is
appended to the log.

```
bmk-custody export --plan plan.json --before report.json --after report-after.json \
  --policy policy.json --log audit.log --out-json export.json --out-csv export.csv
```

The check after in the export is `bmk after`'s, its reports held to the same rules: of the plan's
network, the report after scanning every input the report before scanned, `--min-confirmations` from
1 to 10,000. Where each output arrived, and with how many confirmations, is what that check counted.
A plan made again once a transaction was sent (a fee bump) is exported with the plans it followed,
`--earlier-plan` once for each, newest first, as `bmk after` takes them: each transaction counts in
whichever version of it arrived.
