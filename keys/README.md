# keys

This folder is where the repository publishes the public key that signs each release's
`SHA256SUMS`: `keys/minisign.pub`, a minisign (Ed25519) public key, whose secret half the
maintainer keeps offline.

**The key does not exist yet.** No release carries `SHA256SUMS.minisig` so far, and
`scripts/sign-sums.mjs` refuses to sign anything while `keys/minisign.pub` is not committed here.

Once it is, the same key is also written out in [docs/RELEASING.md](../docs/RELEASING.md), so that
a change of it shows in the history of two files. How the key is made, how a release's sums are
signed and how a download is checked against the key: [docs/RELEASING.md](../docs/RELEASING.md),
and [CODE-SIGNING-POLICY.md](../CODE-SIGNING-POLICY.md) for the rules.
