# Code signing policy

Which files of the BTC Migration Kit are signed, by whom, under which rules, and what a signature
tells the person who downloads them. It covers the releases of this repository,
[github.com/btcmigrationkit/btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit),
and nothing else.

Where things stand: no release is signed with a developer certificate yet (0.1.1, 0.1.2, 0.1.3, 0.1.4, 0.1.5 and 0.2.0 are not). The
release workflow is ready to sign along each route below as soon as that route's settings exist
([docs/RELEASING.md](docs/RELEASING.md) names them); until then it signs nothing. From the release
after 0.1.1, every file of a release carries GitHub's attestation of its provenance, and from 0.1.2
its `SHA256SUMS` carries the maintainer's two minisign signatures (below).

## What is signed

Only the files a release attaches, built by
[.github/workflows/release.yml](.github/workflows/release.yml) on GitHub's own runners, from a tag
`vX.Y.Z` of this public repository:

* **macOS**: the window (the app inside `btc-migration-kit_X.Y.Z_macos_universal.dmg`, and the disk
  image itself) and the four programs of the two macOS command-line archives, with an Apple
  Developer ID certificate, then notarized by Apple;
* **Windows**: the installer `btc-migration-kit_X.Y.Z_windows_x64-setup.exe` and the four programs
  of the Windows archive, with an Authenticode certificate, through one of two services: SignPath
  Foundation, or Microsoft's Artifact Signing in the name of the maintainer's company;
* **every file and `SHA256SUMS`**: GitHub's attestation of build provenance (Sigstore), which names
  the repository, the workflow, the commit and the run that built the file;
* **`SHA256SUMS`**: two minisign signatures made by the maintainer on his own machine, with two keys
  that never touch GitHub, whose public halves the repository publishes in [keys/](keys/README.md):
  `SHA256SUMS.minisig`, by the Ed25519 key `9B21A5EE7AD201FF` in minisign's legacy format, which
  every minisign reads, and `SHA256SUMS.minisig2`, by the SLH-DSA key (hash-based signatures)
  `3122616FB16070E1`, which minisign 2.0 and later read. The two keys:

  ```
  untrusted comment: minisign public key 9B21A5EE7AD201FF
  RWT/AdJ67qUhm0xBYJq26xuaUghOyF8ECdedCD3XwX0YSh6zF8l98h7j
  ```

  ```
  untrusted comment: minisign2 public key 3122616FB16070E1
  U0zhcGCxb2EiMao8mdrKKUKdVSLf979E0eqCZqhwZ52mMeCWRoYLnxb0
  ```

Never signed: a build made on a person's machine, by a fork, from a pull request or from a branch;
anything the workflow did not build from the tag; a file of another project. The components of other
projects each program is built from, all open source, are listed with their licences in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). The libraries the
installers carry from Tauri, NSIS or Microsoft keep the signature of their own makers, or none: they
are not signed under the project's certificates. The Linux files (`.AppImage`, `.deb`) carry no
certificate's signature: their attestation and the signed `SHA256SUMS` cover them.

## Roles

The project has one maintainer, Mounir R'Quiba ([mounirrquiba](https://github.com/mounirrquiba) on
GitHub, administrator of the organisation [btcmigrationkit](https://github.com/btcmigrationkit) and
the only person with write access to this repository). He holds the three roles:

| Role | Who | What it means here |
| --- | --- | --- |
| Author (committer) | Mounir R'Quiba | may change the source and the build scripts without another review |
| Reviewer | Mounir R'Quiba | reviews every change from anyone else (a pull request) before it is merged; nothing from outside is merged unreviewed |
| Approver | Mounir R'Quiba | decides whether a release may be signed: pushes its tag, and approves by hand each signing request SignPath receives |

A person who joins the project is named here, with their role, before they receive it.

## Rules

* **Two-factor authentication** is required on every account that can change the source, start a
  release or sign: GitHub, SignPath, the Apple developer account and Microsoft Azure.
* **Only the release workflow signs**, from a tag of this repository, on GitHub-hosted runners. The
  signing secrets are stored as the repository's encrypted secrets, and only the workflow's signing
  steps receive them, in jobs that compile nothing; the jobs that compile, where the build scripts
  and procedural macros of every crate run, read no secret and hold a token that can only read.
  Each signing step runs only when its route's settings exist, and
  `scripts/release-signing.test.mjs` (in the CI) holds the workflow to all of that.
* **Every signing request through SignPath is approved by hand** by the approver; none is approved
  automatically.
* **The two keys that sign `SHA256SUMS` never touch GitHub**: each secret key is encrypted with its
  own password and used on the maintainer's machine only, by `scripts/sign-sums.mjs`, once the
  release is made; each signature is checked against its published public key before the two are
  attached, together or not at all.
* **A key or a certificate that may be compromised** is revoked at its issuer as soon as it is
  known; the releases it signed are named in a security advisory of this repository
  ([SECURITY.md](SECURITY.md)), and the next release is signed with a new one.

## What a signature tells you, and what it does not

It tells you:

* that the file was built by this repository's release workflow from the tag's source, and has not
  changed since it was signed. The attestation names the commit and the run. A certificate names
  its holder: Apple's names the developer account (the maintainer or his company, as enrolled),
  SignPath Foundation's names the foundation, Microsoft's names the maintainer's company;
* for macOS, that Apple's automated check found no malicious content it knows of when it notarized
  the file.

It does not tell you:

* that the kit has no bug or vulnerability, or that its results are right: the source, its tests
  and its [threat model](THREAT-MODEL.md) are where to judge that;
* that two builds of the same tag give the same bytes: the builds are not proven reproducible yet,
  and a signature adds bytes of its own;
* anything about the servers the window or `bmk-facts` reads the chain from, or about a file
  obtained anywhere but this repository's releases.

A signature does not replace your own check: compare the SHA-256 of what you download with
`SHA256SUMS`, and its attestation (see [docs/RELEASING.md](docs/RELEASING.md)).

## Privacy

The full policy is [PRIVACY.md](PRIVACY.md); the Windows installer of the releases after 0.1.2
shows it, with the licence, before it installs anything. In short, the kit's programs
transfer no information to other networked systems unless the person using them asks for it:

* `bmk` and `bmk-custody` open no connection;
* `bmk-api` listens on the machine it runs on (a loopback address or a Unix socket) and connects
  nowhere;
* `bmk-facts` connects only to the server named on its command line (Electrum, Esplora, Bitcoin
  Core), on this machine unless `--allow-remote` is given, and asks it about the wallet's scripts;
* the window's custodian mode connects nowhere. "Migrate a wallet" reads the chain through the one
  server the person chooses (mempool.space by default), only after the person agrees that this
  server will see the wallet's addresses, and sends a transaction through it only once the person
  confirms it.

Such a server sees the addresses, scripts and transactions it is asked about, and the requester's
IP address; what it does with them is governed by its own privacy policy (mempool.space:
[mempool.space/privacy-policy](https://mempool.space/privacy-policy); Blockstream, for
blockstream.info: [blockstream.com/privacy](https://blockstream.com/privacy)). The kit has no
account and collects no telemetry.

On Windows the window draws its page with Microsoft Edge WebView2, a component of Windows. If it is
missing, the installer downloads Microsoft's WebView2 installer from Microsoft; WebView2 then
follows Windows' own privacy settings.

Signing and attestation happen in the release workflow, not on the person's machine, and add
nothing to the above. An attestation is written to Sigstore's public transparency log: it names the
repository, the workflow, the commit and the files' digests, and nobody who downloads them.

## Installing and removing

The installers change nothing outside the kit's own files, its menu entries and, on Windows, its
uninstall entry, but for WebView2 when Windows lacks it (above). The Windows installer installs for
the current user, without administrator rights, and registers its uninstaller (Settings, Apps). The `.deb` is removed with `sudo apt remove btc-migration-kit`; the `.AppImage`
and the macOS app are removed by deleting them.

## SignPath Foundation (only if that route is taken)

This section is not in effect: no file of the kit is signed by SignPath Foundation. It applies only
once SignPath Foundation has accepted the project, and only to the releases whose Windows files it
signs; for those, the attribution reads:

> Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
> [SignPath Foundation](https://signpath.org)
