// Audit 3, perimeter "publication": what the English texts state about the release, held against
// what the release is (the records of scripts/audit3-data/, see scripts/audit3-record.mjs).
//
//   node --test scripts/audit3-claims.test.mjs
//
// Seven of these tests were RED on b975955: each starts with its RED comment, or with what 0.1.3 fixed. The claims held elsewhere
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
import { advisoryFindings, releaseHeld, releaseTags, tagsAtHead } from './repo-checks.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (path) => readFileSync(join(ROOT, path), 'utf8');
const record = (name) => JSON.parse(read(`scripts/audit3-data/${name}`));
/** A document as one line of text, so that a sentence cut by a line end is still found. */
const prose = (path) => read(path).replace(/\s+/g, ' ');
const tracked = (folder) => execFileSync('git', ['-C', ROOT, 'ls-files', folder], { encoding: 'utf8' }).trim().split('\n');
/** The release the records are of: the repository's version past its tag, else the one tagged before. */
const held = () => releaseHeld(JSON.parse(read('wasm/package.json')).version, releaseTags(), tagsAtHead());

// Fixed in 0.1.3: keys/minisign.pub and keys/minisign2.pub are committed (36bd3ee, the merge of
// lot/signpath-readiness), with the script that signs with both and checks each signature against its
// published key before the two are attached (scripts/sign-sums.mjs, its five classes in
// scripts/sign-sums.test.mjs).
test('BREAKING: the public key of every signature attached to the release is a file the repository tracks in keys/', () => {
    const signatures = record('release.json').assets.filter((a) => /^SHA256SUMS\.minisig/.test(a.name));
    assert.deepEqual(signatures.map((a) => [a.name, a.uploader]), [['SHA256SUMS.minisig', 'mounirrquiba'], ['SHA256SUMS.minisig2', 'mounirrquiba']]);
    const keys = { 'SHA256SUMS.minisig': 'keys/minisign.pub', 'SHA256SUMS.minisig2': 'keys/minisign2.pub' };
    const files = tracked('keys');
    assert.deepEqual(signatures.map((a) => keys[a.name]).filter((key) => !files.includes(key)), [], `signatures are attached and their keys are not in the repository (keys/ tracks: ${files.join(', ')})`);
});

// Fixed in 0.1.3: keys/README.md, README.md, docs/RELEASING.md and CODE-SIGNING-POLICY.md say that both
// keys exist and how to check each signature, SHA256SUMS.minisig2 included (36bd3ee). The documentation
// site serves the old sentences until scripts/publish-docs.mjs publishes docs/ again (a gesture of the
// release, not of this fix).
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

// Fixed in 0.1.3: the sentence "Version {version} is the first with files to download" left the download
// page with its key download.status, in its sixteen languages (f1d7bff), and the comment of
// web/download.mjs no longer says it. The test read that key, which no longer exists: it now looks
// for the claim in every English text of the page and in the comment (scripts/fix3-texts.test.mjs
// holds the sixteen languages).
test('BREAKING: the download page does not call its version the first with files to download when an earlier release has them', async () => {
    const { RELEASE } = await import('../web/download.mjs');
    const said = Object.entries(JSON.parse(read('web/i18n/en.json')).download).map(([key, text]) => [key, String(text).replaceAll('{version}', RELEASE.version)]);
    const earlier = record('github.json').releases.filter((r) => r.tag !== `v${RELEASE.version}` && !r.draft && r.assets.some((name) => name.endsWith('.dmg')));
    assert.ok(earlier.some((r) => r.tag === 'v0.1.1'), 'the record: 0.1.1 had files to download');
    const first = said.filter(([, text]) => /is the first with files to download/.test(text)).map(([key, text]) => `download.${key}: "${text.slice(0, 60)}..."`);
    assert.deepEqual(first, [], `and ${earlier[0].tag} was published with ${earlier[0].assets.length} files`);
    assert.doesNotMatch(read('web/download.mjs'), /first with files to download/);
});

// Fixed in 0.1.3: the three pictures (web/shots/migrate-*.webp) are those of a migration on the main
// network with the window of 0.1.3 (the report, the signer's answer added, the check after, the
// migration complete with at least six confirmations), their SHA-256 in web/download.mjs and their
// captions in the sixteen languages. They were made before the tag v0.1.1 (6a6f8c8) and showed words
// the window replaced in 0.1.2 ("Exposed at rest", "Migrate" for "Key already visible", "Move it").
// The second one was taken again for 0.1.4, whose window lists one signer more. This test reads the
// history: it holds the pictures to the window of the version the page offers, its tag's once it
// exists, the one of HEAD until then, and turns red if desktop/ui changes after the pictures' last
// commit: take them again then, from a migration with the window as it is.
test('DERIVED: the pictures of the app on the download page are not older than the last change of the window in the version the page offers', async () => {
    const { RELEASE } = await import('../web/download.mjs');
    const git = (...args) => execFileSync('git', ['-C', ROOT, ...args], { encoding: 'utf8' }).trim();
    const offered = git('tag', '--list', `v${RELEASE.version}`) || 'HEAD';
    const pictures = git('log', '-1', '--format=%H', '--', 'web/shots');
    const window = git('log', '-1', '--format=%H', offered, '--', 'desktop/ui');
    const older = git('merge-base', pictures, window) === pictures && pictures !== window;
    assert.ok(!older, `the pictures are of ${git('log', '-1', '--format=%h %cI', pictures)}; the window of ${offered} last changed at ${git('log', '-1', '--format=%h %cI', window)}`);
});

// Fixed in 0.1.3: SECURITY.md keeps the WebAssembly module rebuilt to other bytes as a vulnerability and
// says the other files of a release are not proven reproducible yet, so that a rebuild that differs
// from them is not one by itself (scripts/fix3-texts.test.mjs).
test('BREAKING: SECURITY.md does not count as a vulnerability a release file that cannot be rebuilt to the same bytes while the releases are not reproducible', () => {
    const rebuild = record('rebuild.json');
    assert.equal(rebuild.same_bytes, false, 'the record: bmk rebuilt from the tag is not the released bmk');
    assert.equal(rebuild.commit, execFileSync('git', ['-C', ROOT, 'rev-parse', `${record('release.json').tag}^{commit}`], { encoding: 'utf8' }).trim(), 'rebuilt from the tag of the release recorded');
    assert.ok(rebuild.rebuilt.bytes > 1_000_000, `${rebuild.rebuilt.bytes} bytes`);
    assert.match(prose('docs/RELEASING.md'), /Two builds of the same commit are not yet proven to give the same bytes/);
    assert.match(prose('CODE-SIGNING-POLICY.md'), /the builds are not proven reproducible yet/);
    assert.doesNotMatch(prose('SECURITY.md'), /or a release artifact that cannot be rebuilt to the same bytes/);
});

// Fixed once 0.1.3 was published: the two rulesets of docs/RELEASING.md, `main` (no deletion, no
// force push) and `release tags` on refs/tags/v* (no deletion, no force push, no update), set on
// 2026-12-14, active, with no one to bypass them, and recorded again (node scripts/audit3-record.mjs
// github). Found on 2026-12-13: main not protected and no ruleset, while a push to main deploys the
// site and a tag pushed again would have replaced the files of its release. No review is asked and
// tags are created freely: the one maintainer's pushes still go through (scripts/fix3-texts.test.mjs).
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
// Fixed in 0.1.3: release.yml writes THIRD-PARTY-LICENSES.txt with scripts/third-party.mjs --licences
// (no tool to install) into each command-line archive and, as a resource of the app, into each bundle
// of the window (scripts/fix3-notices.test.mjs); the files of 0.1.3 are recorded with it
// (AUDIT3_VERSION=0.1.3 ... node scripts/audit3-record.mjs binaries).
// Vectors: unchanged. API: unchanged.
test('DERIVED: each file of the release that links crates under a licence asking for its notice carries those notices', () => {
    assert.match(prose('LICENSE-MIT'), /The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software\./);
    const deps = record('deps.json');
    const b = record('binaries.json');
    assert.equal(deps.locks.workspace.linked_needing_notice.length, 7, 'bmk links seven such crates');
    assert.equal(deps.locks.window.linked_needing_notice.length, 58, 'the window links fifty-eight');
    const notices = (files) => files.filter((name) => /third|notice|licenses|copyright/i.test(name));
    const without = [];
    for (const [target, programs] of Object.entries(b.programs)) if (notices(programs.files).length === 0) without.push(`bmk-${b.version}-${target}: ${programs.files.filter((f) => /LICENSE/.test(f)).join(', ')} only`);
    if (notices(b.macos_app.contents).length === 0) without.push('the macOS window: no notice in the app');
    if (notices(b.linux.deb_files).length === 0) without.push('the .deb: no notice among its files');
    assert.deepEqual(without, []);
});

test('PASSING: the programs of the release last published state their version, name no machine but GitHub\'s runners, carry their notices and no developer certificate, as the documents say', () => {
    const b = record('binaries.json');
    const v = held().slice(1);
    assert.equal(b.version, v, 'the files of the release held are recorded');
    assert.equal(b.programs['aarch64-apple-darwin'].version_line, `bmk ${v}`);
    const runners = { 'aarch64-apple-darwin': ['/Users/runner'], 'x86_64-apple-darwin': ['/Users/runner'], 'x86_64-unknown-linux-gnu': ['/home/runner'], 'x86_64-pc-windows-msvc': ['C:\\Users\\runneradmin'] };
    for (const [target, homes] of Object.entries(runners)) {
        assert.deepEqual(b.programs[target].files.map((f) => f.replace(/\.exe$/, '')).sort(), ['LICENSE-APACHE', 'LICENSE-MIT', 'README.md', 'THIRD-PARTY-LICENSES.txt', 'bmk', 'bmk-api', 'bmk-custody', 'bmk-facts']);
        for (const name of ['bmk', 'bmk-facts', 'bmk-custody', 'bmk-api']) {
            assert.deepEqual(b.programs[target][name].homes, homes, `${target} ${name}: the only home folder named is the runner's`);
            assert.equal(b.programs[target][name].personal, 0, `${target} ${name}: nothing of the maintainer or his machine`);
        }
    }
    // "No file is signed with a developer certificate yet" (README.md), "no release is signed with a
    // developer certificate yet (0.1.1, 0.1.2, 0.1.3, 0.1.4, 0.1.5 and 0.2.0 are not)" (CODE-SIGNING-POLICY.md).
    assert.match(prose('README.md'), /No file is signed with a developer certificate yet/);
    assert.match(prose('CODE-SIGNING-POLICY.md'), /no release is signed with a developer certificate yet \(0\.1\.1, 0\.1\.2, 0\.1\.3, 0\.1\.4, 0\.1\.5 and 0\.2\.0 are not\)/);
    for (const name of ['bmk', 'bmk-facts', 'bmk-custody', 'bmk-api']) assert.equal(b.programs['x86_64-pc-windows-msvc'][name].authenticode_bytes, 0, `${name}.exe: no Authenticode signature`);
    assert.equal(b.windows.setup.authenticode_bytes, 0, 'the installer: no Authenticode signature');
    assert.equal(b.windows.setup.personal, 0);
    const app = b.macos_app;
    assert.equal(app.signature, 'adhoc', 'the macOS window: the ad hoc signature only');
    assert.equal(app.team, 'not set');
    assert.equal(app.entitlements, false, 'no entitlement');
    assert.equal(app.architectures, 'x86_64 arm64');
    assert.deepEqual(app.contents, ['Info.plist', 'MacOS/bmk-desktop', 'Resources/THIRD-PARTY-LICENSES.txt', 'Resources/icon.icns', '_CodeSignature/CodeResources']);
    assert.equal(app.info_plist.CFBundleShortVersionString, v);
    assert.equal(app.info_plist.CFBundleIdentifier, 'com.btcmigrationkit.kit');
    assert.deepEqual(Object.keys(app.info_plist).filter((key) => /UsageDescription|URLTypes|DocumentTypes|AppTransportSecurity/.test(key)), [], 'the app asks for no device, registers no address scheme and no file type');
    assert.deepEqual(app.program.homes, ['/Users/runner']);
    assert.equal(app.program.personal, 0);
    assert.ok(b.linux.deb_control.split('\n').includes(`Version: ${v}`), b.linux.deb_control);
    assert.match(b.linux.deb_control, /^Maintainer: The btc-migration-kit contributors$/m);
    assert.deepEqual(b.linux.deb_scripts, ['control', 'md5sums'], 'the .deb runs no script at install or removal');
    assert.equal(b.linux.appimage.personal, 0);
    // No secret and no variable is set on the repository: the workflow's signing steps cannot have run.
    const github = record('github.json');
    assert.deepEqual([github.secrets, github.variables], [[], []]);
});

test('NEUTRAL: the two lock files of the release last published are those of main, hold crates of crates.io only, pass cargo-deny with its advisories fetched the day of the record, and the kit\'s own build scripts are those THREAT-MODEL.md names', () => {
    const deps = record('deps.json');
    const tag = record('release.json').tag;
    assert.equal(execFileSync('git', ['-C', ROOT, 'diff', '--stat', tag, deps.commit, '--', 'Cargo.lock', 'desktop/src-tauri/Cargo.lock'], { encoding: 'utf8' }), '', 'the lock files recorded are those of the release\'s tag');
    // "Cargo.lock pins the workspace's 103 packages ... The kit's own build scripts (bmk-cli, bmk-sources,
    // bmk-custody, bmk-api) write each program's Windows version resource" (THREAT-MODEL.md); 0.1.2 had none.
    assert.match(prose('THREAT-MODEL.md'), /pins the workspace's 103 packages/);
    assert.equal(deps.locks.workspace.packages, 103);
    assert.match(prose('THREAT-MODEL.md'), /The kit's own build scripts \(`bmk-cli`, `bmk-sources`, `bmk-custody`, `bmk-api`\) write each program's Windows version resource/);
    assert.deepEqual(deps.locks.workspace.local_build_scripts, ['bmk-api', 'bmk-cli', 'bmk-custody', 'bmk-sources']);
    assert.deepEqual(deps.locks.window.local_build_scripts, ['bmk-api', 'bmk-custody', 'bmk-desktop', 'bmk-sources'], 'the window has Tauri\'s build script and the kit\'s, in its own workspace');
    for (const [name, lock] of Object.entries(deps.locks)) {
        assert.deepEqual(lock.sources, ['registry+https://github.com/rust-lang/crates.io-index'], `${name}: every crate from crates.io`);
        assert.deepEqual([lock.deny.status, lock.deny.summary, lock.deny.errors], [0, 'advisories ok, bans ok, licenses ok, sources ok', []], `${name}: cargo-deny (advisories, yanked crates, licences, sources)`);
        assert.ok(lock.build_scripts.length > 0 && lock.proc_macros.length > 0, `${name}: the crates that run at build time are listed in the record`);
    }
    assert.deepEqual([deps.locks.workspace.build_scripts.length, deps.locks.workspace.proc_macros.length, deps.locks.window.packages, deps.locks.window.build_scripts.length, deps.locks.window.proc_macros.length], [23, 6, 486, 95, 36]);
    assert.equal(deps.advisory_db.length, 1);
    assert.equal(deps.advisory_db[0].fetched.slice(0, 10), deps.recorded, 'the advisory base was fetched the day of the record');
    for (const config of ['deny.toml', 'desktop/src-tauri/deny.toml']) assert.match(read(config), /^yanked = "deny"$/m, `${config}: a yanked crate fails the check`);
    // The kit's graph sets no advisory aside; the window's sets aside only the two of Tauri's GTK 3 stack
    // that cargo-deny reports once its scope is the whole graph (BMK-SURF-09), each with why it does not
    // reach the window (BMK-SURF-14: this check had refused any `ignore` at all).
    assert.deepEqual(advisoryFindings(read('deny.toml'), read('desktop/src-tauri/deny.toml'), read('desktop/src-tauri/Cargo.lock')), []);
});

test('BREAKING: an advisory set aside in the kit\'s graph, one more in the window\'s, or one without its reason is found (BMK-SURF-14)', () => {
    const kitDeny = read('deny.toml');
    const windowDeny = read('desktop/src-tauri/deny.toml');
    const windowLock = read('desktop/src-tauri/Cargo.lock');
    const kitIgnoring = kitDeny.replace('unsound = "all"', 'unsound = "all"\nignore = [{ id = "RUSTSEC-2024-0370", reason = "a reason long enough to pass the length check" }]');
    assert.deepEqual(advisoryFindings(kitIgnoring, windowDeny, windowLock), ['deny.toml: the kit\'s graph sets an advisory aside']);
    const oneMore = windowDeny.replace('ignore = [', 'ignore = [\n    { id = "RUSTSEC-2099-0001", reason = "an advisory no finding of the audit accepted, said at length" },');
    assert.deepEqual(advisoryFindings(kitDeny, oneMore, windowLock), ['desktop/src-tauri/deny.toml: accepts RUSTSEC-2024-0370, RUSTSEC-2024-0429, RUSTSEC-2099-0001, not RUSTSEC-2024-0370, RUSTSEC-2024-0429']);
    const unexplained = windowDeny.replace(/(\{ id = "RUSTSEC-2024-0429"), reason = "[^"]*"/, '$1');
    assert.deepEqual(advisoryFindings(kitDeny, unexplained, windowLock), ['desktop/src-tauri/deny.toml: RUSTSEC-2024-0429 is accepted without a reason']);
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

test('DERIVED: every published artifact states one version, the repository\'s past its tag, crates.io, npm and the release, and the counts the documents give are those of what is served', () => {
    // The library states one version on crates.io and on npm (0.1.3 since 2026-12-14).
    const library = record('npm.json').version;
    assert.equal(record('crates.json').version, library);
    assert.deepEqual(Object.values(record('crates.json').crates).map((c) => c.top_level[0].replace(/^.*-/, '')), Array(9).fill(library));
    assert.equal(record('release.json').tag, held());
    assert.equal(`v${library}`, record('release.json').tag, 'the library and the release state one version');
    const served = Object.keys(record('site.json').served);
    // "The page exists in 16 languages", "N articles in the same 16 languages" (docs/developers/site.md): N is the number of articles the
    // repository holds, and the record of the site served at the audit (12 articles) is a floor, since articles were added after it.
    const languages = readdirSync(join(ROOT, 'web', 'i18n')).filter((name) => name.endsWith('.json')).map((name) => name.replace('.json', ''));
    assert.equal(languages.length, 16);
    assert.match(prose('docs/developers/site.md'), /The page exists in 16 languages/);
    const articles = Object.keys(JSON.parse(readFileSync(join(ROOT, 'web', 'i18n', 'learn', 'en.json'), 'utf8'))).length;
    assert.ok(articles >= 12);
    assert.match(prose('docs/developers/site.md'), new RegExp(`are ${articles} articles in the same 16 languages`));
    for (const language of languages) {
        const base = language === 'en' ? '' : `${language}/`;
        assert.ok(served.includes(`${base}index.html`), `${language}: its page is served`);
        assert.ok(served.includes(`${base}download/index.html`), `${language}: its download page is served`);
        assert.equal(served.filter((path) => new RegExp(`^${base}learn/[^/]+/index\\.html$`).test(path)).length >= 12, true, `${language}: the twelve articles of the audit were served`);
    }
    // "The nine library crates published on crates.io" (docs/developers/layout.md), "nine Rust crates on crates.io" (docs/PUBLISHING.md).
    assert.match(prose('docs/developers/layout.md'), /The nine library crates published on crates\.io/);
    assert.equal(Object.keys(record('crates.json').crates).length, 9);
});
