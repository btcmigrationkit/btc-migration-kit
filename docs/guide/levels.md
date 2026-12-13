# What the levels mean

BIP 362 gives each unspent output one of four levels, from what the chain shows about the public
key that output depends on. The kit gives each output its level, the action BIP 362 pairs with it,
and the evidence behind it: the rule that fired, and the transaction and height where the key was
published or the script revealed.

This guide names the levels as the site does. The report file and the command line write the code of
BIP 362, given beside each name.

| Level | Code | What it means | Action | What to do |
| --- | --- | --- | --- | --- |
| **Key already visible** | `EXPOSED_AT_REST` | the chain shows a public key this output depends on, or its script, or a spend of the same script | `MIGRATE` | move it |
| **Visible when spent** | `EXPOSED_ON_SPEND` | a complete history was checked up to the tip: no exposure found on chain; the key will show when the output is spent | `SWEEP_WHEN_SPENDING` | nothing now; when you spend it, spend every output of its address together, the change to a fresh address |
| **Not known** | `UNDETERMINED` | the facts establish no other level: a partial history, an unknown type, an invalid key | `MIGRATE` | move it; read through a public server, the app keeps it unless you ask (below) |
| reserved, never given | `NOT_EXPOSED` | reserved by BIP 362 for output types no current type qualifies for | `NONE` | never given |

## Why most outputs read Not known with a public server

**Visible when spent** needs a complete history: every transaction of the chain, checked for the key
of the output. A public server lists the transactions of the addresses it is asked about, and the kit
checks each one against its block header, but a server can leave a transaction out, and an address
index does not see a key published in another kind of script. So, read through a server, an output
with no evidence against it stays **Not known** (`UNDETERMINED`), and the app keeps it where it is
unless you tick **Also move the Not known outputs**: the app moves the outputs whose key the chain
shows, **Key already visible** (`EXPOSED_AT_REST`), and the rest is your choice. Moving a Not known
output costs a fee and links its address to the others on the chain, for nothing a server can show.
On the command line, `bmk plan` follows the action of BIP 362 and moves the Not known outputs too.

The same holds after the move: read through a server, the new address answers **Not known**. That is
the expected answer, not a failed move, and the app does not offer to move those coins again.

Only the `full` mode of `bmk-facts`, which reads every block from a Bitcoin Core node of your own,
gives a complete history, and so **Visible when spent** (`EXPOSED_ON_SPEND`).

## What the levels do not say

* **Visible when spent** means "no exposure found on chain", nothing more. A key given to someone else
  with an extended public key, or seen in an unconfirmed or replaced transaction, or on a fork, is
  outside what any facts file shows. You can declare such disclosures (an extended public key you
  gave away, a signed message you published): the report marks the outputs concerned, without
  changing their level.
* The kit gives no score. It describes the chain up to the tip of the facts, and nothing after it.
* A Taproot output (`bc1p...`) shows its key as soon as it is paid: it is **Key already visible**
  (`EXPOSED_AT_REST`) from the start, and the kit never plans a move to one.

## What a move does

Moving an output to a fresh address of the same wallet puts it behind a key the chain has never
shown: until it is spent, the chain shows only a hash of that key. The old key stays shown, and the
fresh address shows its own key the day it is spent.

The site explains the levels at more length, in 16 languages:
[the exposure levels](https://btcmigrationkit.com/learn/exposure-levels/), and
[why a bc1q address and not a bc1p one](https://btcmigrationkit.com/learn/why-bc1q-not-bc1p/).
