// Audit 3, perimeter "publication": what the English texts state about the release, held against
// what the release is (the records of scripts/audit3-data/, see scripts/audit3-record.mjs).
//
//   node --test scripts/audit3-claims.test.mjs
//
// Seven of these tests are RED on b975955: each starts with its RED comment. The claims held elsewhere
// are not held again here: one version everywhere (scripts/repo-checks.test.mjs), the command
// reference against each tool's help (crates/bmk-cli/tests/docs.rs), the 145 reference vectors
// (crates/bmk-core/tests/vectors.rs), the download page's files, links and commands (web/page.test.mjs,
// web/audit-ux.test.mjs), the page's Content-Security-Policy and its silence offline (web/page.test.mjs).

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (path) => readFileSync(join(ROOT, path), 'utf8');
const record = (name) => JSON.parse(read(`scripts/audit3-data/${name}`));
/** A document as one line of text, so that a sentence cut by a line end is still found. */
const prose = (path) => read(path).replace(/\s+/g, ' ');
const tracked = (folder) => execFileSync('git', ['-C', ROOT, 'ls-files', folder], { encoding: 'utf8' }).trim().split('\n');

// RED: the release v0.1.2 carries SHA256SUMS.minisig and SHA256SUMS.minisig2, attached by the
// maintainer on 2026-12-13 at 22:42 UTC, and the repository publishes neither public key: keys/ holds
// its README only (the two keys exist in the maintainer's checkout, untracked, and on the branch
// lot/signpath-readiness, not merged, not pushed). Nobody outside can check the signatures, and the
// one key a person might be handed cannot be compared with the repository's. CODE-SIGNING-POLICY.md
// states that the public half is published in keys/ and that the signature "is checked against the
// published public key before it is attached": it was attached with no key published. HIGH (a public
// statement on the release's security that does not hold; the signatures themselves are right:
// scripts/audit3-published.test.mjs verifies both with the two keys).
// Fix: commit keys/minisign.pub and keys/minisign2.pub (merge lot/signpath-readiness, e40fc1f, which
// also brings the script that signs with both and the documents below).
// Vectors: unchanged. API: unchanged.
test('BREAKING: the public key of every signature attached to the release is a file the repository tracks in keys/', () => {
    const signatures = record('release.json').assets.filter((a) => /^SHA256SUMS\.minisig/.test(a.name));
    assert.deepEqual(signatures.map((a) => [a.name, a.uploader]), [['SHA256SUMS.minisig', 'mounirrquiba'], ['SHA256SUMS.minisig2', 'mounirrquiba']]);
    const keys = { 'SHA256SUMS.minisig': 'keys/minisign.pub', 'SHA256SUMS.minisig2': 'keys/minisign2.pub' };
    const files = tracked('keys');
    assert.deepEqual(signatures.map((a) => keys[a.name]).filter((key) => !files.includes(key)), [], `signatures are attached and their keys are not in the repository (keys/ tracks: ${files.join(', ')})`);
});

// RED: three documents of main (keys/README.md, README.md, docs/RELEASING.md, five sentences) still
// say that the signing key does not exist and that no release is signed with it, while v0.1.2 carries
// two signatures; neither they nor CODE-SIGNING-POLICY.md say that a second signature
// (SHA256SUMS.minisig2, SLH-DSA, read by minisign 2.0 or later) exists or how to check it. The
// documentation site serves the same sentences (developers/releases/releasing). MEDIUM (false on the
// cautious side, but a person who finds the two files is told by the project that they cannot be its own).
// Fix: the documents of the branch lot/signpath-readiness (README.md, docs/RELEASING.md,
// keys/README.md, CODE-SIGNING-POLICY.md), then scripts/publish-docs.mjs to the documentation site.
// Vectors: unchanged. API: unchanged.
test('BREAKING: no document says that the key which signed the release does not exist, and the second signature is documented', () => {
    assert.ok(record('release.json').assets.some((a) => a.name === 'SHA256SUMS.minisig'), 'the release is signed');
    const stale = [
        ['keys/README.md', /The key does not exist yet\.\*\* No release carries `SHA256SUMS\.minisig` so far/],
        ['README.md', /signature of `SHA256SUMS`\*\*, once the key exists \(it does not yet/],
        ['README.md', /is published once it exists \(not yet\)/],
        ['docs/RELEASING.md', /`SHA256SUMS\.minisig`\*\*, once the maintainer's key exists \(it does not yet/],
        ['docs/RELEASING.md', /The key does not exist yet: no release has `SHA256SUMS\.minisig` so far\./],
    ];
    const found = stale.filter(([path, sentence]) => sentence.test(prose(path))).map(([path, sentence]) => `${path}: ${sentence.source.replaceAll('\\', '')}`);
    for (const path of ['README.md', 'docs/RELEASING.md', 'CODE-SIGNING-POLICY.md']) {
        if (!/minisig2/.test(read(path))) found.push(`${path}: says nothing of SHA256SUMS.minisig2`);
    }
    assert.deepEqual(found, []);
});

// RED: the download page of the site says, in its sixteen languages, "Version 0.1.2 is the first with
// files to download" (web/i18n/en.json, download.status, with the version of web/download.mjs). The
// release v0.1.1, published on 2026-12-13 at 08:43 UTC, carries the same nine files. The sentence was
// true of 0.1.1 and followed the version number. LOW.
// Fix: drop "is the first with files to download" from download.status (sixteen languages) and from
// the comment of web/download.mjs, keeping "It is not signed yet and has not been audited yet ...".
// Vectors: unchanged. API: unchanged.
test('BREAKING: the download page does not call its version the first with files to download when an earlier release has them', async () => {
    const { RELEASE } = await import('../web/download.mjs');
    const status = JSON.parse(read('web/i18n/en.json')).download.status.replace('{version}', RELEASE.version);
    const earlier = record('github.json').releases.filter((r) => r.tag !== `v${RELEASE.version}` && !r.draft && r.assets.some((name) => name.endsWith('.dmg')));
    assert.deepEqual(earlier.map((r) => r.tag), ['v0.1.1'], 'the record: 0.1.1 has files to download');
    assert.doesNotMatch(status, /is the first with files to download/, `the page says: "${status.slice(0, 60)}..." and ${earlier[0].tag} was published with ${earlier[0].assets.length} files`);
});

// RED: the three pictures of the app on the download page (web/shots/, "The app") were made before
// the tag v0.1.1 (commit 6a6f8c8) and have not changed since, while the window's interface changed
// between v0.1.1 and v0.1.2 (desktop/ui: 662 lines added, 121 removed), its words among them. Seen on
// 2026-12-13: web/shots/migrate-report.webp shows "Exposed at rest", "Undetermined", "Exposed on
// spend", "Migrate"; the app 0.1.2 (docs/guide/images/mainnet-proof/mainnet-06-report.png) shows
// "Key already visible", "Not known", "Visible when spent", "Move it". The page offers 0.1.2 under
// pictures of an app that no longer reads so. LOW.
// Fix: take the three pictures again with the app the page offers (those of the proof on the main
// network exist), and hold web/shots/ to the release as the guide's pictures are.
// Vectors: unchanged. API: unchanged.
test('DERIVED: the pictures of the app on the download page are not older than the last change of the window in the version the page offers', async () => {
    const { RELEASE } = await import('../web/download.mjs');
    const git = (...args) => execFileSync('git', ['-C', ROOT, ...args], { encoding: 'utf8' }).trim();
    const offered = `v${RELEASE.version}`;
    const pictures = git('log', '-1', '--format=%H', '--', 'web/shots');
    const window = git('log', '-1', '--format=%H', offered, '--', 'desktop/ui');
    const older = git('merge-base', pictures, window) === pictures && pictures !== window;
    assert.ok(!older, `the pictures are of ${git('log', '-1', '--format=%h %cI', pictures)}; the window of ${offered} last changed at ${git('log', '-1', '--format=%h %cI', window)}`);
});

// RED: SECURITY.md counts as a vulnerability "the WebAssembly module or a release artifact that
// cannot be rebuilt to the same bytes". The module can (scripts/audit3-published.test.mjs). A release
// artifact cannot: docs/RELEASING.md and CODE-SIGNING-POLICY.md say so ("not proven reproducible
// yet"), the programs of 0.1.2 carry the folder they were built in (/Users/runner, /home/runner,
// C:\Users\runneradmin), and `bmk` built again from a clean clone of the tag with the same rustc
// has the same size and another SHA-256 (scripts/audit3-data/rebuild.json). By SECURITY.md's own
// list, every file of every release is a vulnerability to report. LOW.
// Fix: in SECURITY.md, keep the module and drop "or a release artifact" until the builds are
// reproducible (or say "once the releases are reproducible").
// Vectors: unchanged. API: unchanged.
test('BREAKING: SECURITY.md does not count as a vulnerability a release file that cannot be rebuilt to the same bytes while the releases are not reproducible', () => {
    const rebuild = record('rebuild.json');
    assert.equal(rebuild.same_bytes, false, 'the record: bmk rebuilt from the tag is not the released bmk');
    assert.equal(rebuild.rebuilt.bytes, 7322800);
    assert.match(prose('docs/RELEASING.md'), /Two builds of the same commit are not yet proven to give the same bytes/);
    assert.match(prose('CODE-SIGNING-POLICY.md'), /the builds are not proven reproducible yet/);
    assert.doesNotMatch(prose('SECURITY.md'), /or a release artifact that cannot be rebuilt to the same bytes/);
});

// RED (a statement of the repository's settings on GitHub, recorded on 2026-12-13; nothing was
// changed there): main is not protected and no ruleset covers the tags v*, while a push to main
// deploys the site and a push of a tag v* builds, attests and publishes a release; a tag pushed again
// replaces the files of its published release (`gh release upload --clobber`), which GitHub does not
// hold immutable here. One account can push today, with two-factor authentication required by the
// organisation, so: LOW. It weighs more with finding "no job that compiles holds a token that can
// write" of scripts/audit3-workflows.test.mjs, since that token can push to main and move a tag.
// Fix (settings, the maintainer's decision): a ruleset on main (no force push, no deletion) and one on
// refs/tags/v* (no update, no deletion). Immutable releases would also refuse the signature of the
// sums, attached after the release is published: sign the draft first, or leave them off.
test('DERIVED: main and the release tags are protected on GitHub, as recorded', () => {
    const github = record('github.json');
    const found = [];
    if (!github.branches.find((b) => b.name === 'main').protected) found.push('main is not protected');
    if (github.rulesets.length === 0) found.push('no ruleset (none for the tags v*)');
    assert.deepEqual(found, []);
});

// RED: the files of the release carry the kit's two licences and no other notice, while the programs
// link crates whose licence offers no Apache-2.0 choice and asks for its own notice in every copy:
// seven for `bmk` (bbqr, bech32, data-encoding, ur and zmij under MIT, hex_lit under MITNFA, minicbor
// under BlueOak-1.0.0), fifty-eight for the window on macOS (MIT, BSD-3-Clause, MPL-2.0, Unicode-3.0,
// ISC; scripts/audit3-data/deps.json lists them). The MIT licence, as the repository's own
// LICENSE-MIT words it: "The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software." cargo-deny checks that each licence is
// allowed, not that its notice ships. LOW (a duty of redistribution, no effect on safety).
// Fix: generate the notices of the linked crates at release time (for instance cargo-about, pinned
// like the other tools) into a THIRD-PARTY-LICENSES file put in each archive, in the .deb, and
// shown by the window.
// Vectors: unchanged. API: unchanged.
test('DERIVED: each file of the release that links crates under a licence asking for its notice carries those notices', () => {
    assert.match(prose('LICENSE-MIT'), /The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software\./);
    const deps = record('deps.json');
    const b = record('binaries.json');
    assert.equal(deps.locks.workspace.linked_needing_notice.length, 7, 'bmk links seven such crates');
    assert.equal(deps.locks.window.linked_needing_notice.length, 58, 'the window links fifty-eight');
    const notices = (files) => files.filter((name) => /third|notice|licenses|copyright/i.test(name));
    const without = [];
    for (const [target, programs] of Object.entries(b.programs)) if (notices(programs.files).length === 0) without.push(`bmk-0.1.2-${target}: ${programs.files.filter((f) => /LICENSE/.test(f)).join(', ')} only`);
    if (notices(b.macos_app.contents).length === 0) without.push('the macOS window: no notice in the app');
    if (notices(b.linux.deb_files).length === 0) without.push('the .deb: no notice among its files');
    assert.deepEqual(without, []);
});

test('PASSING: the programs of 0.1.2 state their version, name no machine but GitHub\'s runners, and carry no developer certificate, as the documents say', () => {
    const b = record('binaries.json');
    assert.equal(b.programs['aarch64-apple-darwin'].version_line, 'bmk 0.1.2');
    const runners = { 'aarch64-apple-darwin': ['/Users/runner'], 'x86_64-apple-darwin': ['/Users/runner'], 'x86_64-unknown-linux-gnu': ['/home/runner'], 'x86_64-pc-windows-msvc': ['C:\\Users\\runneradmin'] };
    for (const [target, homes] of Object.entries(runners)) {
        assert.deepEqual(b.programs[target].files.map((f) => f.replace(/\.exe$/, '')).sort(), ['LICENSE-APACHE', 'LICENSE-MIT', 'README.md', 'bmk', 'bmk-api', 'bmk-custody', 'bmk-facts']);
        for (const name of ['bmk', 'bmk-facts', 'bmk-custody', 'bmk-api']) {
            assert.deepEqual(b.programs[target][name].homes, homes, `${target} ${name}: the only home folder named is the runner's`);
            assert.equal(b.programs[target][name].personal, 0, `${target} ${name}: nothing of the maintainer or his machine`);
        }
    }
    // "No file is signed with a developer certificate yet" (README.md), "no release is signed with a
    // developer certificate yet (neither 0.1.1 nor 0.1.2 is)" (CODE-SIGNING-POLICY.md).
    assert.match(prose('README.md'), /No file is signed with a developer certificate yet/);
    assert.match(prose('CODE-SIGNING-POLICY.md'), /no release is signed with a developer certificate yet \(neither 0\.1\.1 nor 0\.1\.2 is\)/);
    for (const name of ['bmk', 'bmk-facts', 'bmk-custody', 'bmk-api']) assert.equal(b.programs['x86_64-pc-windows-msvc'][name].authenticode_bytes, 0, `${name}.exe: no Authenticode signature`);
    assert.equal(b.windows.setup.authenticode_bytes, 0, 'the installer: no Authenticode signature');
    assert.equal(b.windows.setup.personal, 0);
    const app = b.macos_app;
    assert.equal(app.signature, 'adhoc', 'the macOS window: the ad hoc signature only');
    assert.equal(app.team, 'not set');
    assert.equal(app.entitlements, false, 'no entitlement');
    assert.equal(app.architectures, 'x86_64 arm64');
    assert.deepEqual(app.contents, ['Info.plist', 'MacOS/bmk-desktop', 'Resources/icon.icns', '_CodeSignature/CodeResources']);
    assert.equal(app.info_plist.CFBundleShortVersionString, '0.1.2');
    assert.equal(app.info_plist.CFBundleIdentifier, 'com.btcmigrationkit.kit');
    assert.deepEqual(Object.keys(app.info_plist).filter((key) => /UsageDescription|URLTypes|DocumentTypes|AppTransportSecurity/.test(key)), [], 'the app asks for no device, registers no address scheme and no file type');
    assert.deepEqual(app.program.homes, ['/Users/runner']);
    assert.equal(app.program.personal, 0);
    assert.match(b.linux.deb_control, /^Version: 0\.1\.2$/m);
    assert.match(b.linux.deb_control, /^Maintainer: The btc-migration-kit contributors$/m);
    assert.deepEqual(b.linux.deb_scripts, ['control', 'md5sums'], 'the .deb runs no script at install or removal');
    assert.equal(b.linux.appimage.personal, 0);
    // No secret and no variable is set on the repository: the workflow's signing steps cannot have run.
    const github = record('github.json');
    assert.deepEqual([github.secrets, github.variables], [[], []]);
});

test('NEUTRAL: the two lock files of 0.1.2 are those of main, hold crates of crates.io only, pass cargo-deny with its advisories fetched the day of the record, and the workspace has no build script of its own', () => {
    const deps = record('deps.json');
    assert.equal(execFileSync('git', ['-C', ROOT, 'diff', '--stat', 'v0.1.2', 'HEAD', '--', 'Cargo.lock', 'desktop/src-tauri/Cargo.lock'], { encoding: 'utf8' }), '', 'the lock files have not moved since the tag');
    // "Cargo.lock pins the workspace's 103 packages ... No build script of ours" (THREAT-MODEL.md).
    assert.match(prose('THREAT-MODEL.md'), /pins the workspace's 103 packages/);
    assert.equal(deps.locks.workspace.packages, 103);
    assert.deepEqual(deps.locks.workspace.local_build_scripts, []);
    assert.deepEqual(deps.locks.window.local_build_scripts, ['bmk-desktop'], 'the window has Tauri\'s build script, in its own workspace');
    for (const [name, lock] of Object.entries(deps.locks)) {
        assert.deepEqual(lock.sources, ['registry+https://github.com/rust-lang/crates.io-index'], `${name}: every crate from crates.io`);
        assert.deepEqual([lock.deny.status, lock.deny.summary, lock.deny.errors], [0, 'advisories ok, bans ok, licenses ok, sources ok', []], `${name}: cargo-deny (advisories, yanked crates, licences, sources)`);
        assert.ok(lock.build_scripts.length > 0 && lock.proc_macros.length > 0, `${name}: the crates that run at build time are listed in the record`);
    }
    assert.deepEqual([deps.locks.workspace.build_scripts.length, deps.locks.workspace.proc_macros.length, deps.locks.window.packages, deps.locks.window.build_scripts.length, deps.locks.window.proc_macros.length], [23, 6, 486, 95, 36]);
    assert.equal(deps.advisory_db.length, 1);
    assert.equal(deps.advisory_db[0].fetched.slice(0, 10), deps.recorded, 'the advisory base was fetched the day of the record');
    for (const config of ['deny.toml', 'desktop/src-tauri/deny.toml']) assert.match(read(config), /^yanked = "deny"$/m, `${config}: a yanked crate fails the check`);
    for (const config of ['deny.toml', 'desktop/src-tauri/deny.toml']) assert.doesNotMatch(read(config), /^\s*ignore\s*=/m, `${config}: no advisory is set aside`);
});

test('INVERSE: what CODE-SIGNING-POLICY.md and SECURITY.md say of the accounts holds on GitHub, as recorded: one account can write, two-factor authentication is required, private reports are open', () => {
    const github = record('github.json');
    assert.match(prose('CODE-SIGNING-POLICY.md'), /the only person with write access to this repository/);
    assert.deepEqual(github.collaborators, [{ login: 'mounirrquiba', role_name: 'admin' }]);
    assert.match(prose('CODE-SIGNING-POLICY.md'), /\*\*Two-factor authentication\*\* is required on every account that can change the source/);
    assert.equal(github.organization.two_factor_requirement_enabled, true);
    assert.equal(github.organization.default_repository_permission, 'read');
    assert.match(prose('SECURITY.md'), /GitHub's private vulnerability reporting on this repository/);
    assert.deepEqual(github.private_vulnerability_reporting, { enabled: true });
    assert.equal(github.repository.visibility, 'public');
    const crates = record('crates.json').crates;
    assert.deepEqual([...new Set(Object.values(crates).map((c) => c.registry.published_by))], ['mounirrquiba'], 'the nine crates were published by the maintainer\'s account');
});

test('DERIVED: every published artifact states the one version 0.1.2, and the counts the README gives are those of what is served', () => {
    assert.equal(record('npm.json').version, '0.1.2');
    assert.deepEqual(Object.values(record('crates.json').crates).map((c) => c.top_level[0].replace(/^.*-/, '')), Array(9).fill('0.1.2'));
    assert.equal(record('release.json').tag, 'v0.1.2');
    const served = Object.keys(record('site.json').served);
    // "The page exists in 16 languages", "12 articles in the same 16 languages" (README.md).
    const languages = readdirSync(join(ROOT, 'web', 'i18n')).filter((name) => name.endsWith('.json')).map((name) => name.replace('.json', ''));
    assert.equal(languages.length, 16);
    assert.match(prose('README.md'), /The page exists in 16 languages/);
    assert.match(prose('README.md'), /are 12 articles in the same 16 languages/);
    for (const language of languages) {
        const base = language === 'en' ? '' : `${language}/`;
        assert.ok(served.includes(`${base}index.html`), `${language}: its page is served`);
        assert.ok(served.includes(`${base}download/index.html`), `${language}: its download page is served`);
        assert.equal(served.filter((path) => new RegExp(`^${base}learn/[^/]+/index\\.html$`).test(path)).length, 12, `${language}: twelve articles served`);
    }
    // "The nine library crates published on crates.io" (README.md), "nine Rust crates on crates.io" (docs/PUBLISHING.md).
    assert.match(prose('README.md'), /The nine library crates published on crates\.io/);
    assert.equal(Object.keys(record('crates.json').crates).length, 9);
});
