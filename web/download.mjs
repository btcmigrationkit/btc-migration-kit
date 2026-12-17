// The download page of the site: what it offers, fixed here and never read from a clock or a network.
//
// The release it offers (RELEASE) and the names of its files follow the kit's convention for the
// files a release attaches: the desktop app for each system, the command line for each target, and
// SHA256SUMS, at https://github.com/btcmigrationkit/btc-migration-kit/releases/download/v<version>/.
// The pictures of the app (SHOTS) are files of the site, in web/shots/, each with its size and the
// SHA-256 the build checks.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DIR = dirname(fileURLToPath(import.meta.url));
export const REPO = 'https://github.com/btcmigrationkit/btc-migration-kit';
/** The documentation, as GitBook publishes the repository's docs/ folder, and that folder on GitHub. */
export const DOCS = 'https://docs.btcmigrationkit.com';
export const DOCS_ON_GITHUB = `${REPO}/tree/main/docs`;
export const GUIDE_INSTALL = `${REPO}/blob/main/docs/GUIDE.md#1-install`;
/** The guide's page on where each wallet shows its descriptor or its xpub with its origin. */
export const GUIDE_PUBLIC_DATA = `${REPO}/blob/main/docs/guide/find-your-public-data.md`;
/** The release the page offers: its files carry no developer certificate yet. */
export const RELEASE = { version: '0.2.0', date: '2026-12-17' };
export const LATEST = `${REPO}/releases/latest`;
export const releaseUrl = (name, version = RELEASE.version) => `${REPO}/releases/download/v${version}/${name}`;

/** The desktop app, one entry per system: `kind` is the button's word for the file. */
export const appFiles = (v = RELEASE.version) => [
  { system: 'macos', name: 'macOS', files: [{ kind: '.dmg', file: `btc-migration-kit_${v}_macos_universal.dmg` }] },
  { system: 'windows', name: 'Windows', files: [{ kind: '.exe', file: `btc-migration-kit_${v}_windows_x64-setup.exe` }] },
  {
    system: 'linux',
    name: 'Linux',
    files: [
      { kind: 'AppImage', file: `btc-migration-kit_${v}_linux_amd64.AppImage` },
      { kind: '.deb', file: `btc-migration-kit_${v}_linux_amd64.deb` },
    ],
  },
];

/** The command line (bmk, bmk-facts, bmk-custody, bmk-api), one archive per target. */
export const cliFiles = (v = RELEASE.version) => [
  { label: 'macOS, Apple silicon', target: 'aarch64-apple-darwin', file: `bmk-${v}-aarch64-apple-darwin.tar.gz` },
  { label: 'macOS, Intel', target: 'x86_64-apple-darwin', file: `bmk-${v}-x86_64-apple-darwin.tar.gz` },
  { label: 'Linux, x86-64', target: 'x86_64-unknown-linux-gnu', file: `bmk-${v}-x86_64-unknown-linux-gnu.tar.gz` },
  { label: 'Windows, x64', target: 'x86_64-pc-windows-msvc', file: `bmk-${v}-x86_64-pc-windows-msvc.zip` },
];
export const PROGRAMS = ['bmk', 'bmk-facts', 'bmk-custody', 'bmk-api'];
export const SUMS = 'SHA256SUMS';
/** The maintainer's two signatures of SHA256SUMS (from 0.1.2), the keys that check them, published in
 * the repository's keys/, and the command that checks the classic one (docs/RELEASING.md). The sums
 * are signed: the app itself carries no certificate of Apple or Microsoft yet. */
export const SIGNATURES = ['SHA256SUMS.minisig', 'SHA256SUMS.minisig2'];
export const KEYS = `${REPO}/tree/main/keys`;
export const MINISIGN_COMMAND = 'minisign -Vm SHA256SUMS -p minisign.pub';

/** Every file name the page offers, the sums included. */
export const offeredFiles = (v = RELEASE.version) => [...appFiles(v).flatMap((s) => s.files.map((f) => f.file)), ...cliFiles(v).map((x) => x.file), SUMS];

/** The convention, written once more as a pattern: what a release's file is named. */
export const CONVENTION = [
  /^btc-migration-kit_(\d+\.\d+\.\d+)_macos_universal\.dmg$/,
  /^btc-migration-kit_(\d+\.\d+\.\d+)_windows_x64-setup\.exe$/,
  /^btc-migration-kit_(\d+\.\d+\.\d+)_linux_amd64\.AppImage$/,
  /^btc-migration-kit_(\d+\.\d+\.\d+)_linux_amd64\.deb$/,
  /^bmk-(\d+\.\d+\.\d+)-aarch64-apple-darwin\.tar\.gz$/,
  /^bmk-(\d+\.\d+\.\d+)-x86_64-apple-darwin\.tar\.gz$/,
  /^bmk-(\d+\.\d+\.\d+)-x86_64-unknown-linux-gnu\.tar\.gz$/,
  /^bmk-(\d+\.\d+\.\d+)-x86_64-pc-windows-msvc\.zip$/,
  /^SHA256SUMS$/,
];

/** The commands that check a download, per system; `file` names the file of that system. */
export const verifyCommands = (v = RELEASE.version) => ({
  macos: [`shasum -a 256 --ignore-missing -c ${SUMS}`],
  linux: [`sha256sum --ignore-missing -c ${SUMS}`],
  windows: [`Get-FileHash .\\btc-migration-kit_${v}_windows_x64-setup.exe`, `Select-String windows_x64-setup.exe .\\${SUMS}`],
});
/** The command of a first launch on macOS when macOS calls the app damaged: it removes the download's
 * quarantine mark, as the install guide (docs/guide/install.md) writes it. */
export const macosCommands = () => ['xattr -dr com.apple.quarantine "/Applications/BTC Migration Kit.app"'];
/** The commands of a first launch on Linux. */
export const linuxCommands = (v = RELEASE.version) => [
  `chmod +x btc-migration-kit_${v}_linux_amd64.AppImage`,
  `./btc-migration-kit_${v}_linux_amd64.AppImage`,
  `sudo apt install ./btc-migration-kit_${v}_linux_amd64.deb`,
];

/** The pictures of the app the page shows, in web/shots/: the file, its size, its SHA-256, and the
 * text of its caption (download.shot_<n>). They come from a real migration on the main network with
 * the window of 0.1.3 ("Migrate a wallet": the report, the signer's answer added, the check after,
 * the migration complete with at least six confirmations), the first screen of the window at 1280 by
 * 800, encoded as WebP by headless Chrome (Page.captureScreenshot, quality 80). The second one, the
 * signer's answer added, is taken again on the window of 0.1.4 from the same migration's files: its
 * row of signers shows the NGRAVE ZERO. The three are taken again on the window of 0.2.0: the report
 * and the signer's answer come out the same bytes; the check after, read at block 980,507, finds the
 * new output arrived with 392 confirmations and spent since, which the window of 0.2.0 reads from
 * the kit. */
export const SHOTS = [
  { file: 'migrate-report.webp', width: 1280, height: 800, sha256: '8bb3021163c45725bacf0d3dd61ef3da338a6cf7f15dd3f1819fa257d13a2ae7', caption: 'shot_1' },
  { file: 'migrate-sign.webp', width: 1280, height: 800, sha256: '4e61bd8964072cf4a69383181a1a02145cfa3f7a1878955214415c573ef25f86', caption: 'shot_2' },
  { file: 'migrate-after.webp', width: 1280, height: 800, sha256: 'efa511ba9d37f07f689c897b25f52bb21f15945cef2b9919b40b71eefc518dbe', caption: 'shot_3' },
];
/** The most bytes a picture may weigh. */
export const SHOT_MAX_BYTES = 200 * 1024;

/** What is wrong with the pictures: a file missing, another size, another hash, too heavy, not WebP. */
export function checkShots(shots = SHOTS, read = (f) => readFileSync(join(DIR, 'shots', f))) {
  const faults = [];
  for (const s of shots) {
    let bytes;
    try {
      bytes = read(s.file);
    } catch {
      faults.push(`shots: ${s.file} is missing`);
      continue;
    }
    if (bytes.subarray(0, 4).toString('latin1') !== 'RIFF' || bytes.subarray(8, 12).toString('latin1') !== 'WEBP') faults.push(`shots: ${s.file} is not a WebP picture`);
    else {
      const [w, h] = webpSize(bytes);
      if (w !== s.width || h !== s.height) faults.push(`shots: ${s.file} is ${w} by ${h}, the page says ${s.width} by ${s.height}`);
    }
    if (bytes.length > SHOT_MAX_BYTES) faults.push(`shots: ${s.file} weighs ${bytes.length} bytes (at most ${SHOT_MAX_BYTES})`);
    const sum = createHash('sha256').update(bytes).digest('hex');
    if (sum !== s.sha256) faults.push(`shots: ${s.file} has the SHA-256 ${sum}, the registry ${s.sha256}`);
  }
  return faults;
}

/** The width and height of a WebP picture (lossy VP8, lossless VP8L or extended VP8X). */
export function webpSize(b) {
  const chunk = b.subarray(12, 16).toString('latin1');
  if (chunk === 'VP8 ') return [b.readUInt16LE(26) & 0x3fff, b.readUInt16LE(28) & 0x3fff];
  if (chunk === 'VP8L') {
    const bits = b.readUInt32LE(21);
    return [(bits & 0x3fff) + 1, ((bits >> 14) & 0x3fff) + 1];
  }
  if (chunk === 'VP8X') return [1 + b.readUIntLE(24, 3), 1 + b.readUIntLE(27, 3)];
  return [0, 0];
}

/** Compares two versions written x.y.z: negative, zero or positive. */
export function compareVersions(a, b) {
  const [x, y] = [a, b].map((v) => v.split('.').map(Number));
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
}
