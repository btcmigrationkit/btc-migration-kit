# Migrate a wallet

The app's path for a person: from your wallet's public data to its coins moved to a fresh address of
the same wallet, signed by your own signer. Seven steps, in order: the wallet, the chain data, the
report, the plan, the signature, the finalization and the sending, then the check once the
transaction is confirmed. Nothing to install but the app: it reads the chain through a public
server, and that server sees your wallet's addresses.

The pictures below are a real migration of real bitcoin, made with version 0.1.3 of the app, before
its release, on Bitcoin's main network on 2026-12-14: one output of 17,328 sats on a Taproot address,
whose key the chain shows, moved to a fresh SegWit address given to the app with it, index 3 of the
receive chain of the proof's wallet, the fee raised once, from 0.1 to 1.1 sat/vB, for 110 sats in
all. The chain was read through mempool.space; the signer was a Bitcoin Core wallet in a container
with no network at all. [The proof on the main network](mainnet-proof.md) shows every screen of an
earlier one, made with version 0.1.2, its transactions and its files. Where a picture shows a
refusal, it comes from the app's own test walk, on test data; so do the pictures of the report and of
the check after, which show a wallet of the kit's test vectors with more outputs and levels.

## Before you start

* **The app**: see [Install](install.md).
* **Your wallet's public data**: its output descriptors, or its export (Bitcoin Core's
  `listdescriptors`, a Coldcard's generic JSON export, Sparrow's descriptor file, the parts of
  Locker Vault's watch-only code), or its extended
  public key (`xpub`, `zpub`) with the fingerprint and the path of its origin, the
  `[fingerprint/path]` your wallet writes before it (as in `[d34db33f/84h/0h/0h]zpub...`). An
  extended public key alone is not enough for your signer to sign, and the app refuses it: the
  descriptor your wallet exports carries its origin. A list of addresses can be checked, not moved:
  the app moves the coins to a new address of the same wallet, and a list gives none.
  [Where do I find my descriptor or xpub?](find-your-public-data.md) says where Sparrow, Electrum,
  Bitcoin Core, Coldcard, Ledger Wallet, Trezor Suite and Locker Vault show them.
* **Your signer**: the device or the software that holds the keys. It signs; the app never does.

Never type a recovery phrase or a private key into the app: it refuses them, and needs neither.

When the app opens, choose **Migrate a wallet**. **Custodian mode** is the path of a custodian: see
[Custodian mode](custodian-mode.md).

![The app's first screen: Migrate a wallet, or Custodian mode](images/mainnet/mainnet-00-start.png)

*The first screen: two ways through the app. The app holds no key: your signer signs, and the app
checks what it signed against the plan.*

## 1. Wallet

Choose the network, then paste the wallet's public data, or open a file your wallet wrote (where your
wallet shows it: [Where do I find my descriptor or xpub?](find-your-public-data.md), whose ways the
app repeats under the field, in **Where do I find it?**). **Read the wallet** reads it on this
computer: nothing is sent anywhere. The app lists each descriptor it read,
and which of them can receive the migrated coins: an address that commits to its key by a hash
(`wpkh`, `sh(wpkh)`, `wsh`, `pkh`), never a Taproot one, which shows its key as soon as it is paid.

![The Wallet step: four descriptors read, two of them can receive the coins](images/mainnet/mainnet-02-wallet-read.png)

*The wallet given to the app: two Taproot descriptors, receive and change, which held the coins, and
two SegWit (`wpkh`) ones, those of the proof's wallet, which can receive them.*

A list of addresses, or a wallet whose descriptors cannot receive (Taproot only), is read and can be
checked, but the app says at once that it cannot be migrated, and what to add: your `xpub` or `zpub`
with its origin, or your descriptors.

A key or an address of another network than the one chosen is refused with the network to choose (a
`tpub` with Bitcoin chosen, a `bcrt1q...` address with Testnet4).

An extended public key pasted alone, without its origin (a `zpub` copied from a wallet's screen), is
refused too, with what to paste instead: your signer finds its keys by the master fingerprint and the
path, and without them it would sign nothing. Paste the wallet's descriptor, or write the origin
before the key.

A descriptor whose path names another script type than its own (a `wpkh` descriptor on a BIP 44
path, `m/44h/...`, read from a plain `xpub`) is read and scanned, but cannot receive: your wallet and
a restore of your recovery phrase do not look for that type there.

A recovery phrase or a private key is refused at once: the field is emptied, nothing of it is kept,
and it is never shown back. A line that starts with `#` is a comment, and so is what follows a `#`
after an address (a `#` and a digit, `#1`, numbers a line and starts none): a note of yours there is
read as prose, never taken for a recovery phrase. A private key is refused there too.

![The Wallet step refusing a recovery phrase](images/migrate/migrate-02-wallet-secret-refused.png)

*A recovery phrase pasted by mistake: refused before it is read, and not repeated.*

## 2. Chain data

Where the chain is read from. By default, a public server: mempool.space, or blockstream.info. Before
it asks anything, the app says that this server will see the addresses of your wallet and can link
them together; it sees no key and cannot move your coins. **Agree and read** reads the coins of each
address and the transactions that show their keys, each one checked against its block.

![The Chain data step: mempool.space will see the addresses of this wallet](images/mainnet/mainnet-03-chain-consent.png)

*The public server, and what it will see, said before anything is asked.*

![The chain read at block 980,109: one unspent output of 17,328 sats](images/mainnet/mainnet-05-chain-read.png)

*Read in about eleven minutes, 239 requests: 111 scripts of the wallet and 17 neighbour scripts
asked, six transactions listed and checked by their Merkle proofs, one unspent output.*

For more privacy, **My own server**: an Esplora or Electrum server you run, on this computer by
default. A server on another machine is asked only once you agree that it will see the addresses.

![My own server: a server on another machine refused until you agree](images/migrate/migrate-05-chain-own-refused.png)

*A server that is not on this computer: refused, with a second button to agree that it sees the
addresses.*

A server that does not answer (no connection, a time out) is not a refusal: the app says so in plain
words, offers **Try again** and **Choose another server**, and keeps what the connection returned
folded under **Details**.

![A server that does not answer: try again, or choose another server](images/migrate/migrate-05b-chain-no-answer.png)

*No answer from the server: try again, or choose another one.*

Or **A facts file**, written by `bmk-facts` on the command line, for example from a Bitcoin Core node
of your own in its `full` mode, the only one that reads the complete history.

**Gap limit**, under the source: how many unused addresses in a row the app reads past the last used
one, on each chain. 20 by default, as most wallets count. If your wallet left more addresses unused
in a row (Sparrow and Electrum call this setting the gap limit too), raise it to what your wallet
uses, up to 1,000, and read the chain again. The addresses a plan may take are read whatever the gap
limit: one for each address that holds coins.

![A facts file opened and scanned](images/migrate/migrate-06-chain-file-read.png)

*A facts file written by `bmk-facts`, opened and scanned on this computer.*

## 3. Report

Each unspent output of the wallet, its level, and what to do: see [What the levels mean](levels.md).
The levels are those of the site: **Key already visible** (`EXPOSED_AT_REST`), **Visible when spent**
(`EXPOSED_ON_SPEND`) and **Not known** (`UNDETERMINED`), the code being the one the report file and
the command line write. Read through a server, the history is partial, and the report says so. It can
be saved as JSON and as PDF. On its pages, the app writes every amount with a narrow space between
its groups of digits, 50 000 sats, whatever the language of the computer: a comma or a point there
could be read as a decimal one, fifty sats.

Read through a public server, an output whose key was never seen reads **Not known**, even right
after a migration: that is expected, and the report says so. The app moves the outputs whose key is
visible; the **Not known** ones read **Optional** and stay where they are, unless you tick **Also move
the Not known outputs**, on this step or the next. Each move costs a fee, and a server will answer
**Not known** for them again.

![The Report step: 50,800 sats whose key is visible, 50,000 visible when spent](images/migrate/migrate-07-report.png)

*The test walk's wallet, read from a complete history: three outputs whose key the chain shows are
Key already visible (`EXPOSED_AT_REST`), to move, the one of 800 sats kept for its size; one output
is Visible when spent (`EXPOSED_ON_SPEND`), nothing to do now. In the migration on the main network
above, the output held on a Taproot address was Key already visible, to migrate, for the same reason:
its key is on the chain.*

## 4. Plan

Where the coins go: a fresh address of your own wallet, at the fee rate you choose, and never more
than the most you allow for one transaction. The app proposes a receive address of the script type that
holds most of your coins, so that your wallet sees them where it looks; choose another descriptor
that can receive if you prefer. The plan moves what the report says to move, every output of
one address together, and lists what it keeps, and why, with what would move it.

The fee rate: with the chain, the app reads the server's fee estimates (Esplora's `/fee-estimates`,
or Electrum's `blockchain.estimatefee`), and offers three speeds, **Slow** (about a day), **Normal**
(about an hour) and **Fast** (the next blocks), each with its rate in sat/vB. **Normal** is chosen
first; you can type another rate, with a point or a comma (1.5 or 1,5), and the app says when it is
below the slow estimate or more than twice the fast one. An estimate is the server's guess, not a
promise. Without one (a facts file, a regtest server), type the rate your wallet proposes for a
transaction that can wait a few hours.

One transaction links every address it spends: anyone can see that they belong together. When a
transaction of the plan spends several addresses, the plan says so; **One transaction per BIP 329
label**, with your wallet's labels, keeps groups apart.

The app checks that the new address is fresh by the server's index: the server was asked about every
address of the wallet and the other forms of their keys, and the plan takes an address past the last
one its chain used, that no transaction the server knows of has touched or waits to pay, and whose
key appears in none.
A server can leave a transaction out: the address is new as far as that server knows. With a facts
file of the complete history, it is checked against the whole chain.

Under its figures, the plan shows its lock time: the block of the chain's tip when the chain was read.
The kit writes it in each transaction, as wallets do, so that they can be mined from the next block on
and a miner who mines that block again cannot take them with it.

Change a field after the plan is made, and the plan and the Sign step say which: the plan shown stays
the one made until you make it again. Once a transaction of the plan is sent, its form no longer
changes, since a plan made again from it would forget what was sent: to pay more, use **Raise the
fee**.

![The Plan step: 17,328 sats to a new address, 10 sats of fee](images/mainnet/mainnet-08-plan.png)

*The plan of this migration: one transaction, 17,318 sats to index 3 of the SegWit receive chain, 10
sats of fee at 0.1 sat/vB, a rate typed below mempool.space's slow estimate (0.2 sat/vB), which the
app says, so that the fee could be raised. It can be mined from block 980,110 on.*

## 5. Sign

The unsigned transaction (a PSBT), for the signer you choose: **Prepare the transaction for your
signer** writes a file to save and carry to it, and for a signer that reads QR codes, an animated
code to show it. Beside the code, the app shows what your signer must show: each amount and new
address in full, and the fee. Compare them on the signer's screen before it signs; if it shows another
address, stop. Then the signer's answer: paste its text
or the parts of its code, or open the file it wrote. A Coldcard, once it has signed, gives back the
signed transaction rather than a PSBT: open its `-final.txn`, or paste the hex of its QR code.
Locker Vault reads the code with its camera (**Sign**, then **Start QR Scanner**), never a file, and
answers with an animated code of the signed PSBT: paste its parts, one per line.

![The Sign step: the PSBT for Bitcoin Core, saved as a file](images/mainnet/mainnet-10-sign-psbt.png)

*The signers by name. Bitcoin Core reads a file; a Coldcard Q or a Keystone reads an animated QR
code. Beside it, what the signer must show: the amount, the new address in full, the fee.*

![The signer's answer added](images/mainnet/mainnet-12-sign-answer-added.png)

*The answer of the offline Bitcoin Core wallet, pasted back.*

## 6. Finalize and send

The answer is verified against the plan, signature by signature, and the transaction held to it: its
inputs, its outputs, its fee. An answer signed for another plan is refused, and no transaction is
shown.

![An answer for another plan refused](images/migrate/migrate-11-finalize-refused.png)

*An answer that does not belong to this plan: refused.*

The transaction finalized: its id, the amount to your new address and the fee. Before anything leaves
this computer, the app asks whether to send it through the server you chose. Once sent, it cannot be
called back. You can also save it, and send it some other way. Just before sending, the app reads that
server's tip again: if its chain is behind the transaction's lock time (the server lags, or a block was
undone), nothing is sent, and the app says which blocks; wait a few minutes, then send it again.

![Finalized and held to the plan, and the question before sending](images/mainnet/mainnet-15-send-confirm.png)

*Ten checks held, one signature kept; then the question: send it through mempool.space now?*

![Sent through mempool.space](images/mainnet/mainnet-16-sent.png)

*Sent: the transaction id, Raise the fee, and the next step.*

If the transaction waits too long for a block, **Raise the fee**, on this step or the next, makes the
plan again at a higher rate, from the chain as the app last read it (read again first when it was
read from a server): the coins whose transaction still waits, to the same new address. On a plan of
several transactions, those a block already took are not made again. Sign and send it as before:
the new transaction replaces the one waiting, as every transaction of a plan allows (replace-by-fee,
BIP 125). If the first one confirms before its replacement, the check after counts it, and says that
the migration is complete with it.

Once a transaction is sent, the app keeps the migration on this computer until the check after says
it is complete: close the app and open it again, and its first page offers to check the arrival, or
to forget the migration. Nothing else erases it: until then the app reads no other wallet, and
reading the chain again on step 2 is the check after (step 7), which leaves the plan, the
transactions sent and the chain data read before as they are. It keeps public data only (the plan,
the reports, the transactions sent), never a key
([privacy policy](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/PRIVACY.md)).

![Raise the fee: the plan made again at 1.1 sat/vB, to the same address](images/mainnet/mainnet-20-raise-plan.png)

*This migration's first transaction, at 0.1 sat/vB, still waited at block 980,113: Raise the fee made
the plan again at 1.1 sat/vB, the same coin to the same address for 110 sats of fee, 17,218 sats to
arrive, and the replacement confirmed in block 980,116.*

## 7. After

Once the transaction is confirmed, read the chain again from the same server: the coins arrived at
the new address, the old outputs are spent, nothing else moved, and the levels before and after.

The app calls the migration complete once the coins have 6 confirmations, as the command line does
(`bmk after`): for a while a block can be replaced by another, rarely beyond a few, so a migration
called complete after one confirmation could still be undone. Until then the arrival shows how many it
has, such as 2 of 6. You can ask for fewer: faster, not as sure.

![The After step: the migration is complete](images/migrate/migrate-13-after.png)

*The test walk's check after: 49,645 sats arrived with 6 confirmations, the old outputs are spent,
the kept ones did not move. Read from a complete history, the new output is Visible when spent
(`EXPOSED_ON_SPEND`). The migration on the main network above was read through mempool.space: there
its new output read Not known (`UNDETERMINED`), as every output does from a server's partial history,
and the app says why; its key is not on the chain.*

The output that showed its key is gone; its coins wait at a fresh address, behind a key the chain has
never shown. The old key stays shown, and the new one will show the day that output is spent.

Read through a public server, the new address answers **Not known**, on the site's address check as
in the app: that is the expected answer for a new address, as a server sees only part of the
history, not a sign that the move failed. Moving those coins again would cost a fee and show nothing
more. Only a reading of the complete history, from a node of your own, can give them **Visible when
spent** (`EXPOSED_ON_SPEND`).

## The same on the command line

Every step is a command of the kit: see [Checking your addresses](../GUIDE.md) and
[Migrating your outputs](../MIGRATING.md).
