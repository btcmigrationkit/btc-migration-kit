# Releasing

How a version of the kit is built and published, what its downloadable files are, what they do not
have yet, and what a person sees the first time they open them.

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

Each command-line archive holds the four programs, the README and the two licences. The Linux
builds are made on Ubuntu 24.04: they need its C library (glibc 2.39) or a later one.

## How a release is made

1. The version is set everywhere the kit states it (`scripts/repo-checks.mjs` lists the places:
   the workspace's `Cargo.toml`, `desktop/src-tauri/Cargo.toml`, the README, the threat model,
   the API stability page, the changelog and the release notes); the window's version is the one
   of `desktop/src-tauri/Cargo.toml` (its `tauri.conf.json` states none). `scripts/ci.sh` passes.
2. The commit is tagged `vX.Y.Z` and the tag pushed. `.github/workflows/release.yml` then:
   * checks that the tag's version is the kit's and the window's, and makes a draft release with the
     release notes, each relative link made absolute at the tag by `scripts/release-body.mjs` (a
     release's page is not a file of the repository; a link to nothing stops the release);
   * builds the command line for the four targets (`cargo build --locked --release`), on macOS,
     Linux and Windows runners, and attaches each archive;
   * builds the window with Tauri's command line (`cargo tauri build`, version pinned in the
     workflow): the universal macOS `.dmg`, the Windows NSIS installer, the Linux `.AppImage` and
     `.deb`, renamed to the names above and attached;
   * downloads every file of the release, refuses a missing one or one of another name, writes
     `SHA256SUMS`, attaches it, and publishes the release.
3. Run by hand (`workflow_dispatch`) with an existing tag, the workflow does the same and leaves the
   release a draft, for a maintainer to read before publishing it.

What the workflow fetches, and how each is checked: the Rust toolchain by `rustup`; every crate by
the checksums of `Cargo.lock` (`--locked`), Tauri's command line included; the three AppImage tools
Tauri's bundler would otherwise download unchecked (`AppRun`, `linuxdeploy` and its AppImage
plugin, at fixed versions) by a SHA-256 written in the workflow; on Windows, the NSIS compiler and
its Tauri plugin are fetched by Tauri's bundler, which checks them against hashes of its own (SHA-1
for NSIS, SHA-256 for the plugin), not against a SHA-256 of ours. Its actions are pinned to a
commit.

To check the bundles on a machine before tagging (here macOS, for the processor of the machine):

```
cargo install tauri-cli --version 2.13.0 --locked
cd desktop/src-tauri
cargo tauri build --bundles dmg
```

## What it does not have yet

* **Code signing and notarization.** The files are not signed by a developer certificate: there is
  no Apple Developer ID signature or notarization, and no Windows Authenticode signature. The macOS
  window carries only the ad hoc signature that Apple Silicon requires to run any program; it says
  nothing of who built it. Signed releases are a later step, not this one.
* **Reproducible builds.** Two builds of the same commit are not yet proven to give the same bytes;
  the files are the ones GitHub's runners built, and `SHA256SUMS` only lets a person check that
  what they downloaded is what was attached.
* **A signed `SHA256SUMS`.** The sums are attached by the same workflow, not signed by a key the
  project publishes elsewhere: they catch a damaged download, not a replaced release.

What a person can check today: the SHA-256 of the file against `SHA256SUMS` (on macOS and Linux,
`shasum -a 256 -c SHA256SUMS --ignore-missing` in the folder of the download; on Windows,
`Get-FileHash <file>` in PowerShell, compared by eye), and, for more, building the same version
from its tag.

## The first launch

Because the files are not signed, each system warns once:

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

The window holds no key and asks for none. In "Migrate a wallet" it reads the chain through a
public server (mempool.space by default) only after the person agrees that it sees the wallet's
addresses; see [desktop/README.md](../desktop/README.md) and [THREAT-MODEL.md](../THREAT-MODEL.md).
