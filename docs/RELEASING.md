# Releasing

How a version of the kit is built, signed and published, what its downloadable files are, how a
person checks them, what they do not have yet, and what a person sees the first time they open
them. Who signs what, under which rules: the [Code signing policy](../CODE-SIGNING-POLICY.md).

## What a release holds

Every file is attached to the GitHub release of the version's tag
(`https://github.com/btcmigrationkit/btc-migration-kit/releases/download/vX.Y.Z/<name>`; the latest
one is always at `https://github.com/btcmigrationkit/btc-migration-kit/releases/latest`):

| File | What it is |
| --- | --- |
| `btc-migration-kit_X.Y.Z_macos_universal.dmg` | The window (BTC Migration Kit), macOS 11 or later, Apple Silicon and Intel |
| `btc-migration-kit_X.Y.Z_windows_x64-setup.exe` | The window, Windows 10 or later, 64-bit, installed for the current user |
| `btc-migration-kit_X.Y.Z_linux_amd64.AppImage` | The window, Linux x86-64, one file to run |
| `btc-migration-kit_X.Y.Z_linux_amd64.deb` | The window, Debian and Ubuntu x86-64 |
| `bmk-X.Y.Z-aarch64-apple-darwin.tar.gz` | The command line (`bmk`, `bmk-facts`, `bmk-custody`, `bmk-api`), macOS on Apple Silicon |
| `bmk-X.Y.Z-x86_64-apple-darwin.tar.gz` | The command line, macOS on Intel |
| `bmk-X.Y.Z-x86_64-unknown-linux-gnu.tar.gz` | The command line, Linux x86-64 |
| `bmk-X.Y.Z-x86_64-pc-windows-msvc.zip` | The command line, Windows 64-bit |
| `SHA256SUMS` | The SHA-256 of each file above, one line each (`sha256  name`) |

Each command-line archive holds the four programs, the README and the two licences, and, from 0.1.3,
`THIRD-PARTY-LICENSES.txt`: the licence and notice files of every crate compiled into the programs,
as each package carries them, written when the release is built
(`node scripts/third-party.mjs --licences cli`). Each bundle of the window carries its own
(`--licences window`) as a resource of the app: in `Contents/Resources` on macOS, in the
installation folder on Windows, in the app's folder of the `.deb` and the AppImage. The Linux builds
are made on Ubuntu 24.04: they need its C library (glibc 2.39) or a later one.

Two more things come with a release:

* **an attestation of build provenance for each of the nine files** (from 0.1.2; 0.1.1 has none),
  kept by GitHub (it is not a file of the release): signed through Sigstore, it says that the file
  with this SHA-256 was built by `.github/workflows/release.yml` of this repository, at which commit,
  in which run;
* **`SHA256SUMS.minisig` and `SHA256SUMS.minisig2`**, the maintainer's two minisign signatures of
  `SHA256SUMS`, one with an Ed25519 key and one with an SLH-DSA key (hash-based signatures), made on
  the maintainer's own machine once the release is published ([keys/](../keys/README.md)); 0.1.2 is
  the first release that has them.

## How a release is made

1. The version is set everywhere the kit states it (`scripts/repo-checks.mjs` lists the places:
   the workspace's `Cargo.toml`, `desktop/src-tauri/Cargo.toml`, the README, the threat model,
   the API stability page, the changelog and the release notes); the window's version is the one
   of `desktop/src-tauri/Cargo.toml` (its `tauri.conf.json` states none). `scripts/ci.sh` passes.
2. The commit is tagged `vX.Y.Z` and the tag pushed. `.github/workflows/release.yml` then:
   * checks the signing settings first: each route (below) is set whole or not at all, and the
     step says which files will be signed; a route set in part stops the release before anything
     is built;
   * checks that the tag's version is the kit's and the window's, and makes a draft release with the
     release notes, each relative link made absolute at the tag by `scripts/release-body.mjs` (a
     release's page is not a file of the repository; a link to nothing stops the release); a release
     of that tag already published stops it there, before anything is built;
   * compiles in jobs that read no secret and whose token can only read, because a build runs the
     build scripts and procedural macros of every crate it compiles and, on a runner, a step is no
     boundary: whatever runs in a job can read the job's token and every secret the job reads.
     `cli-build` builds the command line for the four targets (`cargo build --locked --release`) on
     macOS, Linux and Windows runners; `window-build` builds the window with Tauri's command line
     (version pinned in the workflow), first the build (`cargo tauri build --no-bundle`), which
     compiles every crate of the window, then the unsigned packaging (`cargo tauri bundle`): the
     universal macOS `.dmg`, the Windows NSIS installer, the Linux `.AppImage` and `.deb`, renamed to
     the names above; `tauri-cli` builds Tauri's command line for the signed packaging of the macOS
     window. Each hands its files on as artifacts of the run;
   * signs and attaches in jobs that compile nothing and take from an artifact only the plain files
     they expect: `cli` signs and notarizes the macOS programs and signs the Windows ones where their
     route is set, and attaches each archive; `window` signs the Windows installer where a Windows
     route is set and, with the Apple settings, packages the macOS window again with Tauri's
     packaging (`cargo tauri bundle`), the first step to receive the Apple secrets, which signs and
     notarizes the app and signs the disk image, which the workflow then notarizes too; Tauri's
     command line runs there only under the SHA-256 the job `tauri-cli` wrote, as any job of the run
     can replace an artifact of the run and none can change another job's outputs. It attaches the
     window's files;
   * downloads every file of the release, refuses a missing one or one of another name, writes
     `SHA256SUMS`, attaches it, has GitHub attest the provenance of the nine files, and publishes
     the release.
3. Run by hand (`workflow_dispatch`) with an existing tag, the workflow does the same and leaves the
   release a draft, for a maintainer to read before publishing it. Its files replace those already
   attached to that tag's draft. A release already published is refused, by hand or by a tag pushed
   again: its files are never replaced under the sums, the attestations and the signatures people
   check them with.
4. Once the release is published, the maintainer signs its `SHA256SUMS` with the two keys on his
   own machine: `node scripts/sign-sums.mjs vX.Y.Z` with the two secret keys (see "The signature of
   SHA256SUMS" below). The workflow never runs again on a published release (step 3); on a draft, a
   run writes `SHA256SUMS` again and takes any signature attached to it off: sign again after it.

Without any signing setting, the release is the unsigned one: the same nine files under the same
names, every signing step skipped. `scripts/release-signing.test.mjs` (step `repo` of
`scripts/ci.sh`) holds the workflow to it: every file attested, every signing step under the
condition of its route and on its system, no job that compiles reading a secret (not even whether
one is set) or holding a token that can write, every checkout naming the tag in full
(`refs/tags/...`: by a bare name, `actions/checkout` would take a branch of that name first), the
release unchanged without them, the actions pinned to a commit, each job's permissions no wider than
it needs.

What the workflow fetches, and how each is checked: the Rust toolchain by `rustup`; every crate by
the checksums of `Cargo.lock` (`--locked`), Tauri's command line included; what a job that compiles
hands on, by the job that takes it: only the plain files it expects, and Tauri's command line by the
SHA-256 its job wrote; the three AppImage tools
Tauri's bundler would otherwise download unchecked (`AppRun`, `linuxdeploy` and its AppImage
plugin, at fixed versions) by a SHA-256 written in the workflow; on Windows, the NSIS compiler and
its Tauri plugin are fetched by Tauri's bundler, which checks them against hashes of its own (SHA-1
for NSIS, SHA-256 for the plugin), not against a SHA-256 of ours. Its actions are pinned to a
commit, the signing and attestation ones included (`actions/attest-build-provenance`,
`actions/upload-artifact`, `actions/download-artifact`, `signpath/github-action-submit-signing-request`,
`azure/artifact-signing-action`).

To check the bundles on a machine before tagging (here macOS, for the processor of the machine):

```
cargo install tauri-cli --version 2.13.0 --locked
cd desktop/src-tauri
cargo tauri build --bundles dmg
```

## Signing: the settings, route by route

Each route turns on by itself once its settings are in the repository on GitHub: Settings,
Secrets and variables, Actions, then the tab **Secrets** (New repository secret) or **Variables**
(New repository variable). The GitHub CLI does the same: `gh secret set NAME --repo
btcmigrationkit/btc-migration-kit` asks for the value (or reads it from a pipe), `gh variable set
NAME --body VALUE --repo btcmigrationkit/btc-migration-kit` sets a variable. Every name the
workflow reads:

| Name | Kind | Route | What it holds |
| --- | --- | --- | --- |
| `APPLE_CERTIFICATE` | secret | macOS, signature | the Developer ID Application certificate with its private key, exported as `.p12`, in base64 |
| `APPLE_CERTIFICATE_PASSWORD` | secret | macOS, signature | the password given to that `.p12` |
| `APPLE_SIGNING_IDENTITY` | secret | macOS, signature | the certificate's name, `Developer ID Application: NAME (TEAMID)` |
| `APPLE_API_ISSUER` | secret | macOS, notarization | the Issuer ID of the App Store Connect API keys (a UUID) |
| `APPLE_API_KEY` | secret | macOS, notarization | the key's Key ID |
| `APPLE_API_PRIVATE_KEY` | secret | macOS, notarization | the content of `AuthKey_<Key ID>.p8`, its BEGIN and END lines included |
| `WINDOWS_SIGNING` | variable | Windows | the route: `signpath` or `artifact-signing`; not set, nothing for Windows is signed |
| `SIGNPATH_API_TOKEN` | secret | Windows, SignPath | the API token of SignPath's user that submits the requests |
| `SIGNPATH_ORGANIZATION_ID` | variable | Windows, SignPath | the organisation's ID in SignPath |
| `SIGNPATH_PROJECT_SLUG` | variable | Windows, SignPath | the project's slug |
| `SIGNPATH_SIGNING_POLICY_SLUG` | variable | Windows, SignPath | the signing policy's slug |
| `SIGNPATH_WINDOW_CONFIGURATION_SLUG` | variable | Windows, SignPath | the slug of the artifact configuration of the installer |
| `SIGNPATH_CLI_CONFIGURATION_SLUG` | variable | Windows, SignPath | the slug of the artifact configuration of the four programs; not set, the Windows archive is not signed on this route |
| `AZURE_TENANT_ID` | secret | Windows, Artifact Signing | the Microsoft Entra tenant (directory) ID |
| `AZURE_CLIENT_ID` | secret | Windows, Artifact Signing | the application (client) ID of the app registration that signs |
| `AZURE_CLIENT_SECRET` | secret | Windows, Artifact Signing | a client secret of that app registration |
| `ARTIFACT_SIGNING_ENDPOINT` | variable | Windows, Artifact Signing | the account's endpoint, the one of its region, such as `https://weu.codesigning.azure.net` |
| `ARTIFACT_SIGNING_ACCOUNT` | variable | Windows, Artifact Signing | the Artifact Signing account's name |
| `ARTIFACT_SIGNING_PROFILE` | variable | Windows, Artifact Signing | the certificate profile's name |

The macOS signature needs its three secrets, the notarization its three more; Windows needs
`WINDOWS_SIGNING` and the settings of the route it names. A route given in part stops the release
at its first step and says what is missing. When a release is signed for the first time, the page
[Install](guide/install.md), the download page and the release notes are changed to say so.

### macOS: Apple Developer ID and notarization

1. Join the Apple Developer Program (developer.apple.com, 99 USD a year), as yourself or as the
   company; a company needs its D-U-N-S number. The certificate shows the name enrolled.
2. Make the certificate. Only the account holder can. On the Mac: Keychain Access, Certificate
   Assistant, "Request a Certificate From a Certificate Authority", saved to disk. Then on
   developer.apple.com: Certificates, Identifiers & Profiles, Certificates, the **+** button,
   **Developer ID Application** (G2 Sub-CA), upload the request, download the certificate and open
   it: it joins the login keychain with its private key.
3. Export it: Keychain Access, My Certificates, the line "Developer ID Application: ...", Export, as
   `.p12`, with a strong password. Then give the three secrets:

   ```
   security find-identity -v -p codesigning     # the exact name, for APPLE_SIGNING_IDENTITY
   base64 -i DeveloperID.p12 | gh secret set APPLE_CERTIFICATE --repo btcmigrationkit/btc-migration-kit
   gh secret set APPLE_CERTIFICATE_PASSWORD --repo btcmigrationkit/btc-migration-kit
   gh secret set APPLE_SIGNING_IDENTITY --repo btcmigrationkit/btc-migration-kit
   ```

4. Make the notarization key: appstoreconnect.apple.com, Users and Access, Integrations, App Store
   Connect API, **Team Keys**, the **+** button, a name ("btc-migration-kit notarization") and the
   access **Developer**. Write down the Issuer ID (above the list) and the key's Key ID, and
   download `AuthKey_<Key ID>.p8` (Apple lets you download it once). Then:

   ```
   gh secret set APPLE_API_ISSUER --repo btcmigrationkit/btc-migration-kit
   gh secret set APPLE_API_KEY --repo btcmigrationkit/btc-migration-kit
   gh secret set APPLE_API_PRIVATE_KEY --repo btcmigrationkit/btc-migration-kit < AuthKey_KEYID.p8
   ```

5. Keep the `.p12` and the `.p8` offline, off the Mac that builds. To try the signature on the Mac
   before tagging (the certificate in the login keychain):

   ```
   cd desktop/src-tauri
   APPLE_SIGNING_IDENTITY="Developer ID Application: NAME (TEAMID)" \
       cargo tauri build --bundles dmg --config '{"bundle":{"macOS":{"hardenedRuntime":true}}}'
   ```

In the workflow, the window is first built with no secret (`cargo tauri build --no-bundle`) by the
job `window-build`; then, in the job `window`, which compiles nothing, Tauri's packaging
(`cargo tauri bundle`) receives the certificate and the key, signs the app with the hardened
runtime, notarizes it and staples its ticket, then signs the disk image; the workflow notarizes the
disk image and staples its ticket, and checks it with `spctl`. The four programs of each macOS
archive are signed in a keychain made
for the job and deleted after it, with the hardened runtime and a secure timestamp, then
notarized; a program outside an app cannot carry its ticket, so macOS asks Apple for it at the
first launch. A signed program differs from the one a rebuild of the tag gives by its signature.

### Windows through SignPath Foundation

SignPath Foundation signs open-source projects for free, with its own certificate, after reviewing
them. Its conditions ([signpath.org/terms](https://signpath.org/terms)): an OSI licence for every
component (the kit's own is MIT or Apache-2.0), no proprietary code, a project maintained and
already released, two-factor authentication on every account, a published code signing policy,
named "Code signing policy" on the project's home page and on its download page (the README and
[CODE-SIGNING-POLICY.md](../CODE-SIGNING-POLICY.md) are ready, and the footer of every page of
btcmigrationkit.com, the home page and the download page included, links it), a privacy policy, and
a product name and version in every file it signs. Where the repository stands on each: the table
"SignPath Foundation readiness" below.

1. Apply on signpath.org (the open-source application), with the repository, its licence, the
   latest release and the policy. Done: the application is sent and waits for SignPath
   Foundation's answer.
2. Once accepted, in SignPath (app.signpath.io):
   * the organisation's ID (its settings) is `SIGNPATH_ORGANIZATION_ID`;
   * add the predefined trusted build system **GitHub.com** to the organisation and link it to the
     project; the SignPath GitHub App, installed on the repository, adds its audit;
   * the project (slug, for instance `btc-migration-kit`, `SIGNPATH_PROJECT_SLUG`) and its signing
     policy (for instance `release-signing`, `SIGNPATH_SIGNING_POLICY_SLUG`), with the
     foundation's certificate and the maintainer as approver, every request approved by hand;
   * the artifact configuration of the installer (`SIGNPATH_WINDOW_CONFIGURATION_SLUG`), to start
     from (SignPath reviews it; the workflow sends the version as the parameter `version`):

     ```
     <?xml version="1.0" encoding="utf-8"?>
     <artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
       <parameters>
         <parameter name="version" required="true" />
       </parameters>
       <zip-file>
         <pe-file path="btc-migration-kit_${version}_windows_x64-setup.exe" product-name="BTC Migration Kit" product-version="${version}">
           <authenticode-sign />
         </pe-file>
       </zip-file>
     </artifact-configuration>
     ```

   * the artifact configuration of the four programs (`SIGNPATH_CLI_CONFIGURATION_SLUG`): the
     workflow sends them as one artifact, the four `.exe` at its root; SignPath checks each one's
     product name and version against its version resource before it signs it:

     ```
     <?xml version="1.0" encoding="utf-8"?>
     <artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
       <parameters>
         <parameter name="version" required="true" />
       </parameters>
       <zip-file>
         <pe-file path="bmk.exe" product-name="BTC Migration Kit" product-version="${version}">
           <authenticode-sign />
         </pe-file>
         <pe-file path="bmk-facts.exe" product-name="BTC Migration Kit" product-version="${version}">
           <authenticode-sign />
         </pe-file>
         <pe-file path="bmk-custody.exe" product-name="BTC Migration Kit" product-version="${version}">
           <authenticode-sign />
         </pe-file>
         <pe-file path="bmk-api.exe" product-name="BTC Migration Kit" product-version="${version}">
           <authenticode-sign />
         </pe-file>
       </zip-file>
     </artifact-configuration>
     ```

   * a user for the CI, with the role of submitter on that policy; its API token is
     `SIGNPATH_API_TOKEN`;
   * a pipeline policy with an external definition, the repository's file
     [.signpath/policies/btc-migration-kit/release-signing.yml](../.signpath/policies/btc-migration-kit/release-signing.yml),
     added to the signing policy: every job on GitHub's own runners, no signing of a re-run, and
     the ref built protected against force pushes and deletions by a ruleset no one may bypass. Its
     folder and file are named after the slugs proposed above: rename them to the slugs SignPath
     gives, if they differ. Add it at the level **Log** for the first signed release, read what the
     signing request's page reports, then set it to **Enforce**. SignPath's documentation speaks of
     branch rulesets; a release is built from a tag, so check on that first request that it reads
     the tag ruleset below.
3. In GitHub: the variable `WINDOWS_SIGNING` set to `signpath`, the settings above, and the two
   rulesets of "GitHub: main and the release tags" below.
4. At each release the Windows job waits up to an hour for the approver to approve the request in
   SignPath (SignPath sends an e-mail); not approved in time, the release stays a draft. With the
   pipeline policy, a re-run of that job is not signed: run the workflow again by hand
   (`workflow_dispatch`) on the same tag, while the release is still a draft.

The four programs of the Windows archive are signed on this route only with
`SIGNPATH_CLI_CONFIGURATION_SLUG`. SignPath Foundation requires a product name and version in every
file it signs. The installer has them (Tauri writes them); each program has them too, in a Windows
version resource its build script writes for a Windows target linked by link.exe
(`crates/bmk-custody/windows-resource.rs`, included by the build script of `bmk-cli`, `bmk-sources`,
`bmk-custody` and `bmk-api`): product name `BTC Migration Kit`, product and file version the
kit's (`0.2.0`), publisher `The btc-migration-kit contributors`, the file's own name and a
description. The build script writes the compiled resource itself, with no resource compiler and no
crate added (the bytes are those LLVM's `llvm-rc` gives, `crates/bmk-custody/tests/windows_resource.rs`),
and writes nothing for macOS or Linux. The release reads each program's resource back on Windows
before anything is signed, and stops if one differs. The variable can therefore be set with the
others: the Windows archive is then signed on this route too.

### Windows through Microsoft's Artifact Signing

Microsoft's Artifact Signing (formerly Trusted Signing) issues the certificate in the name of a
validated organisation; Public Trust is open to organisations of the European Union, among others.

1. In Azure, with a subscription of the company: register the resource provider
   `Microsoft.CodeSigning` (Subscriptions, Resource providers), then create an **Artifact Signing
   account** (pricing tier Basic) in a region of the service: its name is
   `ARTIFACT_SIGNING_ACCOUNT`, the region's endpoint `ARTIFACT_SIGNING_ENDPOINT` (West Europe:
   `https://weu.codesigning.azure.net`, North Europe: `https://neu.codesigning.azure.net`).
2. Give yourself the role **Artifact Signing Identity Verifier** on the account, then Identity
   validations, Organization, New identity, **Public**: the company's legal name, its website, a
   monitored e-mail address on the company's domain, a business identifier (the SIREN, for a French
   company) and its address; the person who represents it then proves their identity. Microsoft
   takes 1 to 30 business days.
3. Certificate profiles, Create, **Public Trust**, with that identity: its name is
   `ARTIFACT_SIGNING_PROFILE`.
4. Microsoft Entra ID, App registrations, New registration ("btc-migration-kit release signing"):
   its Directory (tenant) ID is `AZURE_TENANT_ID`, its Application (client) ID `AZURE_CLIENT_ID`;
   Certificates & secrets, New client secret: its value is `AZURE_CLIENT_SECRET` (write down when
   it expires, and renew it before). On the Artifact Signing account, Access control (IAM), give
   that app the role **Artifact Signing Certificate Profile Signer**.
5. In GitHub: the variable `WINDOWS_SIGNING` set to `artifact-signing`, and the settings above.

The workflow signs with the app's client secret, not with an OIDC token, so that no job that builds
holds `id-token: write`. The installer and the four programs are signed, with a timestamp of
Microsoft's.

## GitHub: main and the release tags

Set by the repository's administrator on 2026-12-14, in Settings, Rules, Rulesets: `main` (ruleset
29478315) and `release tags` (ruleset 29478316). Rulesets, not the older branch protection rules:
SignPath's pipeline policy reads rulesets. Two of them, each **Active**, with an empty bypass list,
so that the administrator is held to them too:

| Ruleset | Target | Rules |
| --- | --- | --- |
| `main` | branch, the default branch (`~DEFAULT_BRANCH`) | Restrict deletions; Block force pushes |
| `release tags` | tags `v*` (`refs/tags/v*`) | Restrict deletions; Block force pushes; Restrict updates |

A tag of a release can then be pushed once and neither moved nor deleted, and `main` can only move
forward. No rule asks for a pull request or a review: the project has one maintainer, who pushes
his own commits to `main`, and a required review would stop every one of his pushes; changes from
anyone else still come as pull requests he reviews (the [Code signing policy](../CODE-SIGNING-POLICY.md),
Roles). Two-factor authentication is already required by the organisation.

The same with the GitHub CLI, by the administrator:

```
gh api --method POST repos/btcmigrationkit/btc-migration-kit/rulesets --input - <<'JSON'
{"name": "main", "target": "branch", "enforcement": "active", "bypass_actors": [],
 "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
 "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]}
JSON
gh api --method POST repos/btcmigrationkit/btc-migration-kit/rulesets --input - <<'JSON'
{"name": "release tags", "target": "tag", "enforcement": "active", "bypass_actors": [],
 "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
 "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "update"}]}
JSON
gh api repos/btcmigrationkit/btc-migration-kit/rulesets
```

The last command lists them, to check.

## SignPath Foundation readiness

SignPath Foundation's conditions ([signpath.org/terms](https://signpath.org/terms)), each with what
the repository shows of it. Accepting a project stays SignPath Foundation's decision, its judgment
of the project's reputation included.

| Criterion | Evidence in the repository | Status |
| --- | --- | --- |
| No malware, no unwanted program | The source, the threat model ([THREAT-MODEL.md](../THREAT-MODEL.md)); every file of a release built by `.github/workflows/release.yml` from a tag, attested | Met by what the kit is |
| No hacking tool | The kit reads public descriptors and the chain, and tells a holder which outputs show their key; it scans no network, no port and no password, and attacks nothing | Met by what the kit is |
| An OSI licence, for every component | The kit: MIT OR Apache-2.0 ([LICENSE-MIT](../LICENSE-MIT), [LICENSE-APACHE](../LICENSE-APACHE)). Its components and their licences: [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md), checked by `cargo deny` | To confirm with SignPath: the rust-bitcoin crates (`bitcoin`, `secp256k1`, `miniscript` and their kin) are CC0-1.0, a public-domain dedication OSI has not approved, and `hex_lit` is MITNFA; both are permissive, the rest is OSI-approved |
| No proprietary code | [THIRD-PARTY-NOTICES.md](../THIRD-PARTY-NOTICES.md): every crate of every program, and the fonts, icons and QR code library of the pages, each open source | Met |
| Maintained, already released, documented | The releases 0.1.0 to 0.2.0, the [CHANGELOG](../CHANGELOG.md), the README and docs.btcmigrationkit.com | Met |
| Own project, own binaries | Only the files `.github/workflows/release.yml` builds from this repository's tag are sent to SignPath (the installer, the four programs) | Met |
| Built from source, verifiably | GitHub-hosted runners, the artifact uploaded by the run itself, the provenance attested; [.signpath/policies/btc-migration-kit/release-signing.yml](../.signpath/policies/btc-migration-kit/release-signing.yml) | Met in the repository; the pipeline policy to add in SignPath |
| Metadata: product name and version in every file signed | The installer: Tauri; the four programs: their version resource (`crates/bmk-custody/windows-resource.rs`), read back by the release before signing; the artifact configurations above restrict both | Met; the configurations to create in SignPath |
| Privacy policy, published and linked | [PRIVACY.md](../PRIVACY.md), linked from the README and the [Code signing policy](../CODE-SIGNING-POLICY.md) | Met |
| Privacy policy shown during installation | The Windows installer's licence page shows the licence and the privacy policy ([desktop/src-tauri/tauri.windows.conf.json](../desktop/src-tauri/tauri.windows.conf.json), `scripts/installer-text.mjs`) | Met in the repository; seen on the first Windows build of a release |
| An option to turn off data sent to systems the user did not choose | None needed: nothing is sent but to the server the person chooses and agrees to ([PRIVACY.md](../PRIVACY.md)) | Met by what the kit is |
| No system change without warning | The installer installs for the current user, without administrator rights, in its own folder | Met |
| Uninstallation | The Windows installer registers its uninstaller (Settings, Apps); the `.deb` by `apt remove`; [PRIVACY.md](../PRIVACY.md), "Removing everything" | Met |
| Code signing policy on the home and download pages | [CODE-SIGNING-POLICY.md](../CODE-SIGNING-POLICY.md), linked from the README and the footer of every page of btcmigrationkit.com | Met |
| Team roles, approver | The [Code signing policy](../CODE-SIGNING-POLICY.md), Roles: one maintainer, author, reviewer and approver | Met |
| Two-factor authentication | Required by the GitHub organisation; to turn on in SignPath for every account | Met on GitHub; SignPath's once the account exists |
| Main and tags protected | The two rulesets of "GitHub: main and the release tags" above | Met: set on 2026-12-14 |
| SignPath's names for the project | The slugs, the organisation's ID, the artifact configurations and the pipeline policy above | To receive once accepted; then rename the policy file if needed |
| Reputation | A young project (first release 2026-12-12): its history, its releases, the people who use it and the places that name it | SignPath Foundation's judgment, outside the repository |

## The signature of SHA256SUMS

The attestation says which workflow built the files; the maintainer's own signatures of
`SHA256SUMS`, with two keys that never touch GitHub, say that the maintainer vouches for them. The two
keys sign the same file and are always used together:

| Key | Kind | Identifier | Signature | Checked by |
| --- | --- | --- | --- | --- |
| `keys/minisign.pub` | Ed25519, minisign's classic key | `9B21A5EE7AD201FF` | `SHA256SUMS.minisig`, minisign's legacy format | every minisign, 0.11 included |
| `keys/minisign2.pub` | SLH-DSA (hash-based signatures), minisign 2 | `3122616FB16070E1` | `SHA256SUMS.minisig2` | minisign 2.0 or later |

The keys, written out in full (each file's second line), so that a change of either shows here as
well as in [keys/](../keys/README.md) and the [Code signing policy](../CODE-SIGNING-POLICY.md):

```
untrusted comment: minisign public key 9B21A5EE7AD201FF
RWT/AdJ67qUhm0xBYJq26xuaUghOyF8ECdedCD3XwX0YSh6zF8l98h7j
```

```
untrusted comment: minisign2 public key 3122616FB16070E1
U0zhcGCxb2EiMao8mdrKKUKdVSLf979E0eqCZqhwZ52mMeCWRoYLnxb0
```

1. **Once**: the two keys are made with minisign 2 on the maintainer's machine, each secret key
   encrypted with its own password, and their public halves committed here (done for these two):

   ```
   minisign -G -E -p keys/minisign.pub -s ~/.minisign/btc-migration-kit-ed25519.key
   minisign -G -p keys/minisign2.pub -s ~/.minisign/btc-migration-kit.key
   ```

   `-E` makes the Ed25519 key; without it, minisign 2 makes an SLH-DSA key. A key replaced later is
   written out here, in [keys/](../keys/README.md) and in the policy in the same commit.
2. **At each release**, once it is published, on the maintainer's machine, with minisign 2.0 or
   later and the GitHub CLI signed in:

   ```
   node scripts/sign-sums.mjs vX.Y.Z --secret-key ~/.minisign/btc-migration-kit-ed25519.key --secret-key2 ~/.minisign/btc-migration-kit.key
   ```

   `--secret-key` names the Ed25519 secret key and `--secret-key2` the SLH-DSA one (without them,
   minisign's defaults: `~/.minisign/minisign.key` and `~/.minisign/minisign2.key`). The script
   refuses unless both public keys are committed and of their kind. It downloads the release's
   `SHA256SUMS`, refuses it unless it lists exactly the files of the convention at that version,
   then signs it twice with the trusted comment `btc-migration-kit X.Y.Z SHA256SUMS, signed by the
   maintainer` (the form of 0.1.2's), minisign asking for each key's password in turn (the script
   never reads, keeps or prints a password): with the Ed25519 key in
   the legacy format (`minisign -S -l`), which every minisign reads, and with the SLH-DSA key. It
   checks each signature against its key with minisign, checks `SHA256SUMS.minisig` once more as
   minisign 0.11 does (its format, its key, the sums, the trusted comment, with Node's own Ed25519),
   and only then attaches both files to the release, together: one is never attached without the
   other. `--no-upload` stops before attaching and leaves the two files in a temporary folder.

A later run of the release workflow on the same tag writes `SHA256SUMS` again and takes both
signatures off: sign again after it.

## Checking a download

1. **The SHA-256** against `SHA256SUMS`: on macOS and Linux,
   `shasum -a 256 -c SHA256SUMS --ignore-missing` in the folder of the download; on Windows,
   `Get-FileHash <file>` in PowerShell, compared by eye. It shows that the file is the one the
   release lists.
2. **The provenance** (the releases after 0.1.1), with the GitHub CLI, signed in:

   ```
   gh attestation verify btc-migration-kit_X.Y.Z_macos_universal.dmg --repo btcmigrationkit/btc-migration-kit
   ```

   It checks that GitHub attested this file's SHA-256 for a workflow of this repository. To hold it
   to the release workflow and, for a release made by its tag, to the tag, add
   `--signer-workflow btcmigrationkit/btc-migration-kit/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z`.
   The same command checks `SHA256SUMS` and each of the other files.
3. **The maintainer's signatures of `SHA256SUMS`**, with minisign and the keys of
   [keys/](../keys/README.md) (written out above), from 0.1.2, the first release signed. In the folder of
   `SHA256SUMS`, `SHA256SUMS.minisig` and `minisign.pub`, any minisign checks the Ed25519 signature:

   ```
   minisign -Vm SHA256SUMS -p minisign.pub
   ```

   With minisign 2.0 or later and `minisign2.pub`, the SLH-DSA signature:

   ```
   minisign -Vm SHA256SUMS -x SHA256SUMS.minisig2 -p minisign2.pub
   ```

   Each prints `Trusted comment: btc-migration-kit X.Y.Z SHA256SUMS, signed by the maintainer`: X.Y.Z
   must be the version downloaded. Either signature checked is enough; then step 1 ties each file to
   the signed sums.
4. **The code signature**, once a release is signed: on macOS, `spctl --assess --type open
   --context context:primary-signature -v` on the `.dmg`, or `spctl --assess -v` on the app; on
   Windows, the installer's Properties, Digital Signatures, or `Get-AuthenticodeSignature` in
   PowerShell.

For more, build the same version from its tag.

## What it does not have yet

* **Code signing and notarization.** No release is signed by a developer certificate yet: there is
  no Apple Developer ID signature or notarization, and no Windows Authenticode signature, until the
  settings above are in the repository. The macOS window of an unsigned release carries only the ad
  hoc signature that Apple Silicon requires to run any program; it says nothing of who built it.
* **Reproducible builds.** Two builds of the same commit are not yet proven to give the same bytes;
  the files are the ones GitHub's runners built, and `SHA256SUMS` only lets a person check that
  what they downloaded is what was attached.
* **A signed `SHA256SUMS` on the releases before 0.1.2.** 0.1.0 and 0.1.1 have only their sums,
  attached by the workflow that built them: they catch a damaged download, not a replaced release.
  From 0.1.2, the maintainer's two signatures cover the sums; a release made by the workflow carries
  them once the maintainer has run `scripts/sign-sums.mjs` on it.

## The first launch

While the files are not signed (0.1.1, 0.1.2, 0.1.3, 0.1.4, 0.1.5, 0.2.0, and any release made without the signing settings), each
system warns once:

* **macOS.** Opening the window from the `.dmg` (drag it to Applications first), macOS says that
  Apple could not verify that "BTC Migration Kit" is free of malware, and offers only to move it to
  the bin or to keep it. To open it: System Settings, Privacy & Security, then "Open Anyway" next
  to the line that names it, and confirm with the Mac's password. It is asked once. The command-line
  programs downloaded with a browser are stopped the same way; `xattr -d com.apple.quarantine bmk`
  in Terminal lifts it for one program.
* **Windows.** Running the installer, SmartScreen says "Windows protected your PC" and names an
  unknown publisher: "More info", then "Run anyway". The installer puts the window in the user's own
  programs, no administrator rights needed.
* **Linux.** The `.AppImage` is made executable (`chmod +x`) and run; the `.deb` is installed with
  `sudo apt install ./btc-migration-kit_X.Y.Z_linux_amd64.deb`. No warning, and no signature
  checked either.

Signed and notarized, the macOS window opens without the warning. Signed, the Windows installer
names its publisher; SmartScreen may still warn while the certificate has little reputation.

The window holds no key and asks for none. In "Migrate a wallet" it reads the chain through a
public server (mempool.space by default) only after the person agrees that it sees the wallet's
addresses; see [desktop/README.md](../desktop/README.md) and [THREAT-MODEL.md](../THREAT-MODEL.md).
