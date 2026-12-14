# Install

The kit comes in two parts, each a download of its own: the window (the BTC Migration Kit app) and
the command-line tools (`bmk`, `bmk-facts`, `bmk-custody`, `bmk-api`). Neither needs a node or a
server of your own: the chain is read through a public server, unless you choose yours.

The files of each version are attached to its release on GitHub:
[releases/latest](https://github.com/btcmigrationkit/btc-migration-kit/releases/latest). This
version is **not signed yet**: check the SHA-256 sum of what you download against the release's
`SHA256SUMS` file before you open it, as shown below.

## 1. Download

The window:

| System | File |
| --- | --- |
| macOS 11 or later, Apple silicon and Intel | `btc-migration-kit_0.1.2_macos_universal.dmg` |
| Windows 10 or later, 64-bit | `btc-migration-kit_0.1.2_windows_x64-setup.exe` |
| Linux x86-64, one file to run | `btc-migration-kit_0.1.2_linux_amd64.AppImage` |
| Linux x86-64, Debian and Ubuntu | `btc-migration-kit_0.1.2_linux_amd64.deb` |

The command-line tools, the four programs in one archive, with the README, the two licences and, from
0.1.3, `THIRD-PARTY-LICENSES.txt` (the licence and notice files of the crates they are built from):

| System | File |
| --- | --- |
| macOS, Apple silicon | `bmk-0.1.2-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `bmk-0.1.2-x86_64-apple-darwin.tar.gz` |
| Linux (x86-64) | `bmk-0.1.2-x86_64-unknown-linux-gnu.tar.gz` |
| Windows (64-bit) | `bmk-0.1.2-x86_64-pc-windows-msvc.zip` |

The Linux builds are made on Ubuntu 24.04: they need its C library (glibc 2.39) or a later one.

Download the file for your system and `SHA256SUMS` into the same folder, from the release page or
from a terminal:

```
curl -LO https://github.com/btcmigrationkit/btc-migration-kit/releases/download/v0.1.2/btc-migration-kit_0.1.2_macos_universal.dmg
curl -LO https://github.com/btcmigrationkit/btc-migration-kit/releases/download/v0.1.2/SHA256SUMS
```

## 2. Check the SHA-256 sum

`SHA256SUMS` holds one line per file of the release: its SHA-256 sum, two spaces, its name. The
sum of the file you downloaded must be the one on its line.

On macOS, in the folder of the download:

```
shasum -a 256 -c SHA256SUMS --ignore-missing
```

On Linux:

```
sha256sum -c SHA256SUMS --ignore-missing
```

Each prints the name of the file followed by `OK`. Anything else (`FAILED`, or no line at all)
means the file is not the one the release lists: delete it and download it again.

On Windows, in PowerShell, compute the sum and compare it with the file's line in `SHA256SUMS`:

```
Get-FileHash .\btc-migration-kit_0.1.2_windows_x64-setup.exe -Algorithm SHA256
Select-String btc-migration-kit_0.1.2_windows_x64-setup.exe .\SHA256SUMS
```

The two sums must be equal (PowerShell writes it in capitals, the file in small letters: the
letters are the same).

A sum checked this way shows that the file is the one the release page lists; it does not show who
built it. The signed, reproducible release, which will show that, is not there yet.

## 3. First launch of the window

### macOS

Open the `.dmg` and drag **BTC Migration Kit** into **Applications**. The app is not notarized by
Apple yet, so the first time macOS refuses to open it and says it cannot verify the app. Then:

1. open **System Settings**, then **Privacy & Security**;
2. under **Security**, a line names BTC Migration Kit: click **Open Anyway**;
3. confirm with your password; the app opens, and opens normally from then on.

If macOS says instead that the app "is damaged and can't be opened", it is the quarantine mark of
the download that it refuses, not the app. Once the sum is checked, remove the mark, then open the
app again:

```
xattr -dr com.apple.quarantine "/Applications/BTC Migration Kit.app"
```

### Windows

Run `btc-migration-kit_0.1.2_windows_x64-setup.exe`. The installer is not signed yet, so Microsoft
Defender SmartScreen may say "Windows protected your PC": click **More info**, check that the file
name is the one you checked, then **Run anyway**.

### Linux

The AppImage runs where it is, once it may be executed:

```
chmod +x btc-migration-kit_0.1.2_linux_amd64.AppImage
./btc-migration-kit_0.1.2_linux_amd64.AppImage
```

If it says that FUSE is missing, install the FUSE 2 library (on Ubuntu 22.04 `libfuse2`, on Ubuntu
24.04 `libfuse2t64`). On Debian and Ubuntu, the `.deb` installs the app in the system's menu
instead:

```
sudo apt install ./btc-migration-kit_0.1.2_linux_amd64.deb
```

## 4. The command-line tools

Unpack the archive: it holds one folder, named like the archive. Put the four programs where your
shell finds them. On macOS and Linux:

```
tar -xzf bmk-0.1.2-aarch64-apple-darwin.tar.gz
cd bmk-0.1.2-aarch64-apple-darwin
sudo mkdir -p /usr/local/bin
sudo install bmk bmk-facts bmk-custody bmk-api /usr/local/bin/
```

On Windows, unpack the `.zip` and add its folder to your `PATH`, or run the programs from it.

A program downloaded with a browser on macOS carries the quarantine mark, and macOS refuses to run
it the first time. Downloaded with `curl` as above, it carries none. Otherwise, remove the mark
from the four programs:

```
xattr -d com.apple.quarantine bmk bmk-facts bmk-custody bmk-api
```

Check the tools with the test vectors of BIP 362:

```
bmk vectors
```

## 5. Build from source

To build the tools or the app yourself instead, see
[Building from source](../developers/building.md).
