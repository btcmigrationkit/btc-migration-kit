# Custodian mode

The app's custodian mode takes a custodian through the migration of a batch under a written
policy: the policy and its approvals, the plan held to it, the PSBTs for the signers, their answers
verified, the check after the move, the export for reporting, and the audit log. It is the
command line's [custodian mode](../CUSTODY.md), step by step, with nothing to type.

Choose **Custodian mode** on the app's first screen. Every step is a call of the kit's local API,
answered in the app's own process. In this mode the app holds no key and connects nowhere: approvals
are signed with `bmk-custody approve` and log checkpoints with `bmk-custody log-checkpoint`,
transactions on the signers. The mode first asks for the audit log, an existing one or a new one,
and appends every event to it, refusals included.

The pictures below were taken in the app's page, with the demonstration files the repository
writes from its migration vectors (test keys only: never send coins to their descriptors), by the
walk that tests the window (`desktop/dev/smoke.mjs`).

## 1. Policy

The policy file (`custody-policy/1`) and the approvals of its approvers. The window shows its
limits, its hours, its allowed destinations and its approvers, and who signed it.

![The Policy step, nothing opened yet](images/custodian/01-policy-empty.png)

*The custodian mode opens on the policy: the policy file and the approvals, nothing opened yet.*

A file that is not a policy is refused, with what it is and which file to open, and nothing is
shown; the kit's own words and error code are folded under **Details**:

![A plan opened as a policy, refused](images/custodian/02-policy-refused.png)

*A plan opened where the policy is expected: "This file is a plan, not a policy", the file marked, no policy shown.*

The policy read, before its approvals: it does not count yet.

![The policy read, before its approvals](images/custodian/03-policy-unapproved.png)

*The policy read: its limits, hours, destinations and approvers. Without its approvals it does not count yet.*

![The policy approved by two of its three approvers](images/custodian/04-policy.png)

*Approved by Treasury and Risk, two of its three approvers: the policy counts.*

## 2. Plan

A plan is opened, or made here from the report and its facts, and held at once to the policy:
every check, and both quorums.

![A plan without its approvals, refused](images/custodian/05-plan-refused.png)

*A plan held to the policy at once: every check shown, and the plan's quorum not met, so it is refused.*

![The same plan, held, once its approvals are opened](images/custodian/07-plan-held.png)

*The plan's approvals opened: the same plan now holds to the policy, both quorums met.*

![Making a plan in the window](images/custodian/15-plan-make.png)

*A plan made here, from the report and its facts: the wallet's descriptors, the destination, the fee rate and the most fee per transaction.*

![The plan made is the plan the approvers signed](images/custodian/16-plan-made.png)

*The plan made has the digest of the plan the approvers signed: their approvals still hold, and the steps after it start again.*

## 3. Signers

The PSBTs for the signer chosen: a file to save, and for a signer that reads QR codes, a code, in
parts that turn when the PSBT needs more than one. Without the plan's approvals, nothing is written,
and the refusal is logged.

![The PSBT for a Coldcard Q, as a BBQr code](images/custodian/08-signers.png)

*The PSBT for the signer chosen among eleven, Locker Vault among them: a Coldcard Q reads a BBQr code, here of one part; Bitcoin Core gets a file.*

## 4. Finalize

The signers' answers, one per cosigner, opened as a file, base64 or QR parts. Each signature is
verified against the plan, and the transaction held to it; it is then ready to broadcast, saved as
a file: through a public server's broadcast page (the step names it for the network), or from a
node of your own, with the commands that test and send it. An answer the signer finalized, as
Bitcoin Core does by default, is taken like any other.

![The Finalize step, before any answer](images/custodian/09-finalize-empty.png)

*Finalize waits for the signers' answers, one per cosigner: a file, base64 or QR parts.*

![An answer for another plan, refused](images/custodian/10-finalize-refused.png)

*An answer signed for another plan: a check fails, and no transaction is shown.*

![The signer's answer finalized](images/custodian/11-finalized.png)

*The answer verified and the transaction held to the plan: its id, the checks held and the signatures kept.*

## 5. After

Once the transactions confirm: the report before, the report after, and the check.

![The check after the migration](images/custodian/12-after.png)

*Once confirmed: every planned output arrived, the kept ones did not move, nothing was paid to a migrated address.*

## 6. Export

The batch for reporting, as JSON and CSV, tied to the head of the audit log.

![The export of the batch](images/custodian/13-export.png)

*The batch exported as JSON and CSV, tied to the head of the audit log.*

## 7. Audit log

The log verified: its head, the checkpoints approvers signed, the policies in force, and every entry
with its time and what it records.

![The audit log after two refusals](images/custodian/06-log-refusals.png)

*The audit log records the refusals too: the plan checked and refused, then the PSBT step refused.*

![The audit log verified](images/custodian/14-log.png)

*The log verified: ten entries, the chain holds; its head, to publish or to have an approver sign as a checkpoint (none yet here); every entry with its time and what it records.*

## Try it yourself

From a checkout of the repository, the window's page runs in a browser against the real kit, with
the demonstration files:

```
cargo build -p bmk-api -p bmk-custody
node desktop/dev/demo.mjs --custody target/debug/bmk-custody --out /tmp/demo
node desktop/dev/serve.mjs --api target/debug/bmk-api --log /tmp/demo/audit.log
```

Open the address it prints, then the files of `/tmp/demo`. The pictures of this page are taken by
the window's walk, which drives the same page in a headless Chrome and checks each state:

```
CHROME_BIN=/path/to/chrome SMOKE_SHOTS=shots node desktop/dev/smoke.mjs
```
