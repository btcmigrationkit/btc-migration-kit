# keys

This folder is where the repository publishes the two public keys that sign each release's
`SHA256SUMS`. Both exist; the maintainer keeps their secret halves off GitHub, each encrypted with
its own password.

| File | Kind | Identifier | Signature it checks | Read by |
| --- | --- | --- | --- | --- |
| `keys/minisign.pub` | minisign, Ed25519 (the classic key) | `9B21A5EE7AD201FF` | `SHA256SUMS.minisig`, in minisign's legacy format | every minisign, 0.11 included |
| `keys/minisign2.pub` | minisign 2, SLH-DSA (hash-based signatures) | `3122616FB16070E1` | `SHA256SUMS.minisig2` | minisign 2.0 or later |

The two keys sign the same file and are used together: `scripts/sign-sums.mjs` makes both signatures,
checks each against its key here, and attaches both to the release or neither. A person checks the
classic signature with any minisign, and the SLH-DSA one with minisign 2.0 or later; either one is
enough to know the sums are the ones the maintainer signed, and checking both does no harm. The
SLH-DSA signature rests on hash functions only, not on elliptic curves; the Ed25519 one is the one
older tools read.

The keys are also written out in [docs/RELEASING.md](../docs/RELEASING.md) and in
[CODE-SIGNING-POLICY.md](../CODE-SIGNING-POLICY.md), so that a change of either shows in the history
of three files. How the keys were made, how a release's sums are signed and how a download is checked:
[docs/RELEASING.md](../docs/RELEASING.md); the rules: [CODE-SIGNING-POLICY.md](../CODE-SIGNING-POLICY.md).

0.1.2 is the first release signed: its `SHA256SUMS.minisig` and `SHA256SUMS.minisig2` carry the
trusted comment `btc-migration-kit 0.1.2 SHA256SUMS, signed by the maintainer`, the form the script
writes for every later release. The releases before it, 0.1.0 and 0.1.1, have only their
`SHA256SUMS`.
