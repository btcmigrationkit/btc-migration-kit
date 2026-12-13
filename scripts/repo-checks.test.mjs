// Proofs of scripts/repo-checks.mjs and scripts/ci.sh in five classes (node --test).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { CLAIMS, FAMILY, LOT_NAMES, NAMES, PEOPLE_DOCS, PLACEHOLDER, PUBLIC_DOCS, ROOT, VERSION_STATED, kitVersion, versionFindings, TYPOGRAPHY, anchorOf, brokenLinks, ciSteps, findings, headings, repoFiles, uncheckedDownloads, unnamedTests, unpinnedActions, workflowSteps } from './repo-checks.mjs';

const ci = (...args) => spawnSync('bash', [join(ROOT, 'scripts', 'ci.sh'), ...args], { encoding: 'utf8' });
const WORKFLOW = readFileSync(join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');

test('PASSING: the repository as it is holds: every link leads somewhere, no product name, no em dash or emoji, the CI runs every step', () => {
    assert.deepEqual(findings(), []);
    assert.ok(repoFiles().includes('docs/GUIDE.md') && repoFiles().includes('SECURITY.md') && repoFiles().includes('CONTRIBUTING.md'));
});

test('BREAKING: a link to nothing, a heading that does not exist, a product name, an em dash, an emoji, a claim of protection: each found', () => {
    const exists = (p) => p === 'docs/GUIDE.md' || p === 'README.md';
    const headingsOf = () => ['build-and-run'];
    assert.deepEqual(brokenLinks('docs/GUIDE.md', '[a](../README.md) [b](NOPE.md) [c](../README.md#nowhere) [d](../README.md#build-and-run)', exists, headingsOf), ['NOPE.md', '../README.md#nowhere']);
    assert.deepEqual(brokenLinks('README.md', '[escape](../../etc/passwd)', exists, headingsOf), ['../../etc/passwd']);
    assert.ok(NAMES.test(`a tool of ${['Lo', 'cker'].join('')}`), 'the name, built here so that this file does not carry it');
    assert.ok(TYPOGRAPHY.test(`a${String.fromCodePoint(0x2014)}b`));
    assert.ok(TYPOGRAPHY.test(String.fromCodePoint(0x1f512)));
    // The claims are built here from their parts, so that this file does not carry them.
    for (const claim of [['post', 'quantum safety'].join('-'), ['Post', 'Quantique'].join('-'), ['post', 'quantum'].join(' '), ['quantum', 'safe'].join('-'), 'future-proof']) assert.ok(CLAIMS.test(claim), claim);
    // An internal work unit named in a public document: a lot, a milestone's code, a proof of concept's code.
    for (const unit of ['lot M2g', 'the window (M4d)', 'signed builds (M5b)', 'POC-K4', 'lots K5 and L4d']) assert.ok(LOT_NAMES.test(unit), unit);
    // Before the repository is opened: an action on a tag, or a field left for the maintainer.
    assert.deepEqual(unpinnedActions('      - uses: actions/checkout@v4\n        uses: a/b@main\n      - uses: c/d@' + 'f'.repeat(40) + '\n'), ['actions/checkout@v4', 'a/b@main']);
    // A download the workflow does not check: piped into tar, or written and never hashed.
    assert.deepEqual(uncheckedDownloads('curl -sSfL https://x.org/a.tgz | tar -xz -C "$T"\ncurl -sSfL -o "$T/b.tgz" https://x.org/b.tgz\ntar -xzf "$T/b.tgz"\n'), ['https://x.org/a.tgz', 'https://x.org/b.tgz']);
    assert.ok(PLACEHOLDER.test(['**[TO BE', 'FILLED BY THE MAINTAINER'].join(' ')));
    const run = ci('nope');
    assert.equal(run.status, 2);
    assert.match(run.stderr, /no step "nope"/);
});

test('NEUTRAL: external links, code blocks and the build output are not read; listing the steps runs none and writes nothing', () => {
    assert.deepEqual(brokenLinks('README.md', '[web](https://example.org/x) [mail](mailto:a@b.c)\n```\n[code](not-a-file.md)\n```\n', () => false), []);
    // The names of output types, standards and hashes are not taken for work units.
    for (const t of ['P2PKH', 'P2WSH', 'P2MR', 'BIP 341', 'SHA-256', 'E2E', '2-of-3', 'secp256k1', 'Mk4', 'BIP 32']) assert.ok(!LOT_NAMES.test(t), t);
    assert.ok(repoFiles().every((f) => !f.startsWith('target/') && !f.includes('__pycache__')));
    const before = statSync(join(ROOT, 'Cargo.lock')).mtimeMs;
    const run = ci('--list');
    assert.equal(run.status, 0);
    assert.deepEqual(run.stdout.trim().split('\n'), ciSteps());
    assert.equal(statSync(join(ROOT, 'Cargo.lock')).mtimeMs, before);
});

test('INVERSE: the workflow runs every step of the script, and the script declares every step the workflow runs; a download checked is not reported', () => {
    assert.deepEqual(workflowSteps(WORKFLOW), [...ciSteps()].sort());
    const missing = WORKFLOW.replace('- run: scripts/ci.sh deny', '- run: echo no deny');
    assert.ok(!workflowSteps(missing).includes('deny'));
    const extra = `${WORKFLOW}\n      - run: scripts/ci.sh coverage\n`;
    assert.ok(workflowSteps(extra).includes('coverage') && !ciSteps().includes('coverage'));
    // The same download, checked: written, then its SHA-256 compared before it is unpacked.
    const fetched = 'curl -sSfL -o "$T/b.tgz" https://x.org/b.tgz\n';
    assert.deepEqual(uncheckedDownloads(`${fetched}echo "${'a'.repeat(64)}  $T/b.tgz" | shasum -a 256 -c -\ntar -xzf "$T/b.tgz"\n`), []);
    assert.deepEqual(uncheckedDownloads(`${fetched}tar -xzf "$T/b.tgz"\n`), ['https://x.org/b.tgz']);
});

test('DERIVED: the guide names the modes bmk-facts has, its links resolve to headings GitHub would make, the people\'s documents are the ones checked', () => {
    const facts = readFileSync(join(ROOT, 'crates', 'bmk-sources', 'src', 'bin', 'bmk-facts.rs'), 'utf8');
    const guide = readFileSync(join(ROOT, 'docs', 'GUIDE.md'), 'utf8');
    for (const mode of ['light', 'full', 'utxos', 'tables']) {
        assert.match(facts, new RegExp(`bmk-facts ${mode} `), mode);
        assert.match(guide, new RegExp(`\\| \`${mode}\` \\|`), mode);
    }
    assert.equal(anchorOf('BIP 362 version and test vectors'), 'bip-362-version-and-test-vectors');
    assert.ok(headings(readFileSync(join(ROOT, 'README.md'), 'utf8')).includes('build-and-run'));
    assert.ok(PEOPLE_DOCS('docs/GUIDE.md') && PEOPLE_DOCS('.github/ISSUE_TEMPLATE/bug.yml') && !PEOPLE_DOCS('crates/bmk-core/src/level.rs'));
    // Every Markdown file a reader meets is held to the claims and the work units, the notes of the proofs of concept aside.
    for (const f of ['README.md', 'THREAT-MODEL.md', 'docs/FACTS-FORMAT.md', 'docs/API-STABILITY.md', 'desktop/README.md', 'vectors/migration/README.md']) assert.ok(PUBLIC_DOCS(f), f);
    assert.ok(!PUBLIC_DOCS('pocs/poc-k5/README.md') && !PUBLIC_DOCS('crates/bmk-core/src/level.rs'));
    // Ready to open: reports go through GitHub's private reporting (no personal address in a public file), and every
    // action of the workflow is pinned to a commit, its tag in a comment.
    const security = readFileSync(join(ROOT, 'SECURITY.md'), 'utf8');
    assert.match(security, /private vulnerability reporting on this repository/);
    assert.ok(!PLACEHOLDER.test(security));
    assert.deepEqual(unpinnedActions(WORKFLOW), []);
    assert.deepEqual(uncheckedDownloads(WORKFLOW), []);
    assert.ok(/wasm\/fetch-llvm\.sh/.test(WORKFLOW) && !/brew install/.test(WORKFLOW), 'the CI takes its clang from wasm/fetch-llvm.sh, never from Homebrew');
    assert.ok([...WORKFLOW.matchAll(/uses: \S+@[0-9a-f]{40} # (v\d+)/g)].length >= 2);
});

// ---- The kit's version: one, stated the same everywhere it is stated.

const CARGO = readFileSync(join(ROOT, 'Cargo.toml'), 'utf8');
const VERSION = kitVersion(CARGO);
/** A repository of the files that state the version, as they stand, and `extra` files or changes. */
function repoOf(extra = {}) {
    const texts = Object.fromEntries(VERSION_STATED(VERSION).map(([f]) => [f, readFileSync(join(ROOT, f), 'utf8')]));
    Object.assign(texts, extra);
    const files = Object.keys(texts).filter((f) => texts[f] !== null);
    return [files, (f) => texts[f]];
}

test('PASSING: the kit is at one release version, stated by the README, the threat model, the API page, the changelog, the release notes and the window', () => {
    assert.match(VERSION, /^\d+\.\d+\.\d+$/);
    assert.deepEqual(versionFindings(...repoOf(), VERSION), []);
    assert.equal(readFileSync(join(ROOT, 'CHANGELOG.md'), 'utf8').match(/^## (?!Unreleased\b)(\S+)/m)[1], VERSION);
    assert.ok(repoFiles().includes(`docs/release-notes-${VERSION}.md`));
});

test('BREAKING: a document stating another version, a missing one, an older changelog entry first, a development version left behind: each found', () => {
    const readme = readFileSync(join(ROOT, 'README.md'), 'utf8').replace(`Status: version ${VERSION},`, 'Status: version 9.9.9,');
    const changelog = `# Changelog\n\n## 0.0.9 (2026-01-01)\n\n## ${VERSION} (2026-12-12)\n`;
    const found = versionFindings(...repoOf({ 'README.md': readme, 'CHANGELOG.md': changelog, [`docs/release-notes-${VERSION}.md`]: null, 'web/i18n/learn/en.json': `{"x": "at version ${VERSION}-dev"}` }), VERSION);
    assert.deepEqual(found, [
        `version: README.md does not state ${VERSION}`,
        `version: CHANGELOG.md does not state ${VERSION}`,
        `version: docs/release-notes-${VERSION}.md is missing`,
        `version: web/i18n/learn/en.json names ${VERSION}-dev, a development version of the release ${VERSION}`,
    ]);
    assert.deepEqual(versionFindings([], () => '', kitVersion('[package]\nname = "x"\n')), ['version: Cargo.toml declares no version in [workspace.package]']);
});

test('NEUTRAL: other version numbers are not the kit\'s, and the notes of pocs/ keep the development versions they record', () => {
    const others = 'BIP 362 version 0.8.1, BIP 360 0.13.0, Rust 1.92, wasm-bindgen 0.2.130, LLVM 23.1.2';
    assert.deepEqual(versionFindings(...repoOf({ 'docs/GUIDE.md': others, 'pocs/poc-k4/README.md': `bmk-${VERSION}-dev-aarch64-apple-darwin` }), VERSION), []);
    // The changes since the release, above its entry, leave the release stated.
    const unreleased = `# Changelog\n\n## Unreleased\n\n### Fixed\n\n* a fix\n\n## ${VERSION} (2026-12-12)\n`;
    assert.deepEqual(versionFindings(...repoOf({ 'CHANGELOG.md': unreleased }), VERSION), []);
    const olderUnder = `# Changelog\n\n## Unreleased\n\n## 0.0.9 (2026-01-01)\n\n## ${VERSION} (2026-12-12)\n`;
    assert.deepEqual(versionFindings(...repoOf({ 'CHANGELOG.md': olderUnder }), VERSION), [`version: CHANGELOG.md does not state ${VERSION}`]);
});

test('INVERSE: the version comes from [workspace.package], not from another section; a development version is stated as itself and not refused', () => {
    assert.equal(kitVersion('[package]\nversion = "9.9.9"\n\n[workspace.package]\nversion = "1.2.3"\nedition = "2021"\n\n[dependencies]\nx = { version = "4.5.6" }\n'), '1.2.3');
    const dev = '0.2.0-dev';
    const texts = Object.fromEntries(VERSION_STATED(dev).map(([f]) => [f, '']));
    texts['desktop/src-tauri/Cargo.toml'] = `[package]\nversion = "${dev}"\n`;
    texts['README.md'] = `Status: version ${dev}, built from source.`;
    texts['docs/API-STABILITY.md'] = `The kit is version ${dev}.`;
    texts['THREAT-MODEL.md'] = `Version covered: ${dev}, the next.`;
    texts['CHANGELOG.md'] = `# Changelog\n\n## ${dev} (unreleased)\n`;
    texts[`docs/release-notes-${dev}.md`] = `# btc-migration-kit ${dev}\n`;
    assert.deepEqual(versionFindings(Object.keys(texts), (f) => texts[f], dev), []);
});

test('DERIVED: the workspace\'s path dependencies and the window carry the version; the README, the changelog and the release notes lead to each other', () => {
    for (const m of CARGO.matchAll(/^(bmk-[a-z]+) = \{ path = "[^"]+", version = "([^"]+)" \}$/gm)) assert.equal(m[2], VERSION, m[1]);
    assert.ok([...CARGO.matchAll(/^bmk-[a-z]+ = \{ path/gm)].length >= 10);
    assert.match(readFileSync(join(ROOT, 'desktop', 'src-tauri', 'Cargo.toml'), 'utf8'), new RegExp(`^version = "${VERSION.replace(/\./g, '\\.')}"$`, 'm'));
    assert.match(readFileSync(join(ROOT, 'README.md'), 'utf8'), /\]\(CHANGELOG\.md\)/);
    assert.match(readFileSync(join(ROOT, 'CHANGELOG.md'), 'utf8'), new RegExp(`\\]\\(docs/release-notes-${VERSION.replace(/\./g, '\\.')}\\.md\\)`));
    assert.match(readFileSync(join(ROOT, 'docs', `release-notes-${VERSION}.md`), 'utf8'), /\]\(\.\.\/CHANGELOG\.md\)/);
});

test('BREAKING: a Rust test whose name does not start with its class is found, after any attribute and in a proptest block', () => {
    const src = [
        '#[test]\nfn round_trips() {}',
        '#[test]\n#[ignore = "slow"]\nfn slow_case() {}',
        '#[tokio::test]\nasync fn reads() {}',
        'proptest! {\n    #[test]\n    fn any_bytes(b in any::<u8>()) {}\n}',
        '#[test]\nfn passing_kept() {}',
    ].join('\n\n');
    assert.deepEqual(unnamedTests(src), ['round_trips', 'slow_case', 'reads', 'any_bytes']);
});

test('NEUTRAL: the five classes pass, and a function that is not a test is not read', () => {
    const src = ['passing', 'breaking', 'neutral', 'inverse', 'derived'].map((c) => `#[test]\nfn ${c}_case() {}`).join('\n') + '\nfn helper() {}\n#[cfg(test)]\nmod tests {}';
    assert.deepEqual(unnamedTests(src), []);
    for (const name of ['passing_a', 'derived_b']) assert.ok(FAMILY.test(name), name);
    for (const name of ['passing', 'passingx_a', 'cbor_round_trips', 'Passing_a']) assert.ok(!FAMILY.test(name), name);
});

test('DERIVED: every Rust test of the repository is named by its class, so the count of the README is a count of classified tests', () => {
    assert.deepEqual(findings().filter((f) => f.startsWith('tests: ')), []);
});
