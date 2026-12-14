# Questions

## Does the kit see my private key or my recovery phrase?

No. It reads public data only: descriptors, extended public keys, addresses. It never asks for a
private key, an extended private key or a recovery phrase, and refuses one given by mistake before
reading it, without repeating it. It never signs: your signer does, and the kit only verifies the
signatures it gives back.

## Who sees my addresses?

The server the chain is read from: by default a public Esplora server (mempool.space, or
blockstream.info). It sees the addresses of your wallet, and can link them together. The report says
that a remote server saw them. To keep them to yourself, read the chain from a server or a Bitcoin
Core node of your own; the kit itself sends nothing anywhere else.

## Does the app send the transaction?

Only once you confirm it: the app shows the finalized transaction, its amount to your new address and
its fee, then asks whether to send it through the server you read the chain from. You can also save
it and send it some other way. The command line never sends anything: you send the transaction
yourself, through a public server or your own node.

## Do I need a Bitcoin node?

No. A public server is enough to check a wallet and to move it. A node of your own is an option, for
privacy, and its `full` mode is the only one that reads the complete history.

## Why move an output whose key the chain shows?

An attacker able to derive a private key from its public key could spend the coins behind any key
the chain shows, for as long as they stay there. Bitcoin's proposals (BIP 360, BIP 362) discuss such
an attacker, a large quantum computer; no one can say whether or when one will exist. Coins behind
a key the chain has never shown give such an attacker nothing to start from until they are spent.
The kit states what the chain shows; it promises nothing beyond it. The site's article
[What a quantum computer would threaten](https://btcmigrationkit.com/learn/quantum-risk-bitcoin/)
keeps to what the proposals state.

## Why does it refuse a Taproot address as the destination?

A Taproot output shows its key as soon as it is paid: moving coins there would show the key the move
is meant to hide. The kit moves outputs to addresses that commit to a hash of the key (`bc1q...`,
and the older `3...` and `1...` forms), of the same wallet.

## Where do I find my descriptor or xpub?

In your wallet software: [Where do I find my descriptor or xpub?](find-your-public-data.md) gives the
way in Sparrow, Electrum, Bitcoin Core, Coldcard, Ledger Wallet and Trezor Suite. A list of
addresses can be checked, not moved.

## Why are some outputs kept?

It depends on where the chain was read. Read through a public server, the normal path, outputs whose
key the chain has not shown read **Not known** (`UNDETERMINED`): a server sees only part of the
history, so it cannot vouch that their key was never shown, and the coins a migration just moved read
so too. The app keeps them where they are unless you tick **Also move the Not known outputs**, and
moves the outputs whose key the chain shows; on the command line, `bmk plan` moves them too, as the
action of BIP 362 says. Read from your own node in its `full` mode, which checks the complete
history, the same outputs read **Visible when spent** (`EXPOSED_ON_SPEND`) and stay where they are:
nothing to do until you spend them. Outputs of 10,000 sats or less stay too, unless you ask for them:
they may carry an inscription or a rune, which a move could spoil (10,000 sats is the postage ord gave
an inscription by default). Every output kept is listed in the plan with its reason.

## Which signers can sign?

Any signer that reads a PSBT. Eleven are known by name, with the QR format each one reads: Coldcard
Q and Krux (BBQr); Keystone 3 Pro, Passport, Jade, SeedSigner, Sparrow and Locker Vault (UR); the
NGRAVE ZERO (UR, the PSBT in NGRAVE's signing request); Coldcard Mk4 and Bitcoin Core (a file). For
Keystone, Passport, Jade, SeedSigner and the NGRAVE ZERO the QR format is the one their makers
document, and for Locker Vault the one its code reads (not published); none has yet been tried on
the devices themselves.

Once the signatures are complete, a Coldcard gives back the signed transaction itself rather than a
PSBT (its QR code, or `-final.txn` on its card), and so can Passport and Sparrow: the app takes it,
and holds it to the plan like any answer ([what each signer gives back](../MIGRATING.md)).

## Is the app signed?

Not yet: check the SHA-256 sum of what you download against the release's `SHA256SUMS`
([Install](install.md)). A sum shows that the file is the one the release lists, not who built it.
Signed, reproducible releases are not there yet.

## Can I check an address without installing anything?

Yes: [btcmigrationkit.com](https://btcmigrationkit.com/) checks addresses in your browser, with the
kit's own code. Nothing is sent unless you pick a public server.
