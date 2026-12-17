// Proofs of scripts/repo-checks.mjs and scripts/ci.sh in five classes (node --test).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { CLAIMS, INTERNAL_REFERENCES, LOT_NAMES, NAMES, PEOPLE_DOCS, PLACEHOLDER, PUBLIC_DOCS, REPOSITORY, ROOT, VERSION_STATED, kitVersion, versionFindings, TYPOGRAPHY, anchorOf, brokenLinks, brokenRepositoryLinks, changelogVersion, ciSteps, findings, headings, manifestOf, publishFindings, publishingPlan, repoFiles, uncheckedDownloads, unpinnedActions, workflowSteps, FAMILY, unnamedTests, releaseHeld, releaseTags, siteRecordHeld, tagsAtHead, ciCheckNames, readmeFindings, keywordFindings, CRATES_KEYWORD, NPM_KEYWORD, SEARCH_TERM, BRAND, OTHER_NAMES, DESCRIBED, brandFindings, pinFindings } from './repo-checks.mjs';

const ci = (...args) => spawnSync('bash', [join(ROOT, 'scripts', 'ci.sh'), ...args], { encoding: 'utf8' });
const WORKFLOW = readFileSync(join(ROOT, '.github', 'workflows', 'ci.yml'), 'utf8');
const DESKTOP = readFileSync(join(ROOT, '.github', 'workflows', 'desktop.yml'), 'utf8');
const BOTH = [WORKFLOW, DESKTOP];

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
    assert.deepEqual([...new Set(BOTH.flatMap(workflowSteps))].sort(), [...ciSteps()].sort());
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
    for (const w of BOTH) assert.deepEqual(unpinnedActions(w), []);
    for (const w of BOTH) assert.deepEqual(uncheckedDownloads(w), []);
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

test('PASSING: the kit is at one release version, stated by the README, the threat model, the API page, the changelog, the release notes, the window and the npm package', () => {
    assert.match(VERSION, /^\d+\.\d+\.\d+$/);
    assert.deepEqual(versionFindings(...repoOf(), VERSION), []);
    assert.equal(changelogVersion(readFileSync(join(ROOT, 'CHANGELOG.md'), 'utf8')), VERSION);
    assert.equal(JSON.parse(readFileSync(join(ROOT, 'wasm', 'package.json'), 'utf8')).version, VERSION);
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
    // A version the kit never states, so that this example is never one the release check refuses.
    const dev = '99.0.0-dev';
    const texts = Object.fromEntries(VERSION_STATED(dev).map(([f]) => [f, '']));
    texts['desktop/src-tauri/Cargo.toml'] = `[package]\nversion = "${dev}"\n`;
    texts['README.md'] = `Status: version ${dev}, built from source.`;
    texts['docs/API-STABILITY.md'] = `The kit is version ${dev}.`;
    texts['THREAT-MODEL.md'] = `Version covered: ${dev}, the next.`;
    texts['CHANGELOG.md'] = `# Changelog\n\n## ${dev} (unreleased)\n`;
    texts[`docs/release-notes-${dev}.md`] = `# btc-migration-kit ${dev}\n`;
    texts['wasm/package.json'] = `{ "name": "@btcmigrationkit/wasm", "version": "${dev}" }\n`;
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

// ---- The publication: the crates and the npm package docs/PUBLISHING.md describes.

const FILES = repoFiles();
const readRepo = (f) => readFileSync(join(ROOT, f), 'utf8');
/** The repository's files and texts, with `changes` applied (a text, or null for a file taken away). */
function repoWith(changes = {}) {
    const files = [...new Set([...FILES, ...Object.keys(changes)])].filter((f) => changes[f] !== null);
    return [files, (f) => (f in changes ? changes[f] : readRepo(f))];
}
const PUBLISHED = FILES.filter((f) => /^crates\/[^/]+\/Cargo\.toml$/.test(f)).map((f) => manifestOf(readRepo(f))).filter((m) => m.published).map((m) => m.name);

test('PASSING: nine crates are published, as docs/PUBLISHING.md says, in an order where each comes after the crates it uses; the changelog opens on its Unreleased section or on the release', () => {
    assert.deepEqual(publishFindings(FILES, readRepo), []);
    assert.equal(PUBLISHED.length, 9);
    const plan = publishingPlan(readRepo('docs/PUBLISHING.md'));
    assert.deepEqual(plan.commands, plan.order);
    assert.equal(plan.order[0], 'bmk-core');
    assert.equal(plan.order.at(-1), 'bmk-ops');
    // Between releases the changelog opens on Unreleased; on the day of a release, on the release itself.
    assert.match(readRepo('CHANGELOG.md'), new RegExp(`^# Changelog\n\n## (Unreleased|${VERSION.replaceAll('.', '\\.')} \\(\\d{4}-\\d{2}-\\d{2}\\))\n`));
    assert.deepEqual(brokenRepositoryLinks(readRepo('crates/bmk-ops/README.md')), []);
});

test('BREAKING: a crate published out of order, one that uses an internal crate, missing metadata, licence or docs lint, a work unit in its docs, a link into the repository to nothing: each found', () => {
    const doc = readRepo('docs/PUBLISHING.md');
    const swapped = doc.replace('1. `bmk-core`\n2. `bmk-inputs`', '1. `bmk-inputs`\n2. `bmk-core`').replace('cargo publish --locked -p bmk-core\ncargo publish --locked -p bmk-inputs', 'cargo publish --locked -p bmk-inputs\ncargo publish --locked -p bmk-core');
    assert.deepEqual(publishFindings(...repoWith({ 'docs/PUBLISHING.md': swapped })), ['publish: docs/PUBLISHING.md publishes bmk-inputs before bmk-core, which it uses']);
    const ops = readRepo('crates/bmk-ops/Cargo.toml');
    const found = publishFindings(...repoWith({
        'crates/bmk-ops/Cargo.toml': ops.replace('[dependencies]\n', '[dependencies]\nbmk-sources = { workspace = true }\n').replace('readme = "README.md"\n', '').replace('missing_docs = "warn"\n', ''),
        'crates/bmk-ops/LICENSE-MIT': null,
        'crates/bmk-ops/src/lib.rs': `${readRepo('crates/bmk-ops/src/lib.rs')}\n/// Made in lot M2i.\npub const X: u8 = 0;\n`,
    }));
    assert.deepEqual(found, [
        'publish: docs/PUBLISHING.md publishes bmk-ops before bmk-sources, which it uses',
        'publish: bmk-ops uses bmk-sources, which is not published',
        'publish: crates/bmk-ops/Cargo.toml needs readme = "README.md"',
        'publish: crates/bmk-ops/LICENSE-MIT is missing',
        'publish: crates/bmk-ops/Cargo.toml does not warn on missing_docs ([lints.rust])',
        'publish: crates/bmk-ops/src/lib.rs names an internal work unit in its documentation (lot M2)',
    ]);
    const internal = readRepo('crates/bmk-api/Cargo.toml').replace('publish.workspace = true', 'publish = true');
    assert.ok(publishFindings(...repoWith({ 'crates/bmk-api/Cargo.toml': internal })).includes('publish: crates/bmk-api/Cargo.toml publishes bmk-api, docs/PUBLISHING.md says otherwise'));
    assert.ok(INTERNAL_REFERENCES.test('B1 to B5 of the study of 2026-12-08') && INTERNAL_REFERENCES.test('the migration of milestone 2'));
    const exists = (p) => p === 'docs/GUIDE.md';
    assert.deepEqual(brokenRepositoryLinks(`[a](${REPOSITORY}/blob/main/docs/NOPE.md) [b](${REPOSITORY}/blob/main/docs/GUIDE.md#nowhere)`, exists, () => ['checking-your-addresses']), [`${REPOSITORY}/blob/main/docs/NOPE.md`, `${REPOSITORY}/blob/main/docs/GUIDE.md#nowhere`]);
    assert.equal(changelogVersion('# Changelog\n\n## 0.1.0 (2026-12-12)\n\n## Unreleased\n'), null, 'an Unreleased section after a release is out of order');
});

test('NEUTRAL: internal crates need no metadata, the prose of a crate and its comments that are not documentation may name what they like, links elsewhere are not followed', () => {
    const sources = readRepo('crates/bmk-sources/Cargo.toml');
    assert.ok(!manifestOf(sources).published && manifestOf(sources).inheritsLints);
    assert.deepEqual(publishFindings(...repoWith({ 'crates/bmk-ops/src/lib.rs': `${readRepo('crates/bmk-ops/src/lib.rs')}\n// Written in lot M2i (a comment, not documentation).\n` })), []);
    assert.deepEqual(brokenRepositoryLinks('[x](https://github.com/other/repo/blob/main/NOPE.md) [y](https://docs.rs/bmk-core)\n```\n[z](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/NOPE.md)\n```\n', () => false), []);
    assert.equal(changelogVersion(`# Changelog\n\n## ${VERSION} (2026-12-12)\n`), VERSION, 'a changelog without an Unreleased section');
});

test('INVERSE: the internal crates are the ones docs/PUBLISHING.md keeps, and taking a crate out of the publication is caught both ways', () => {
    const plan = publishingPlan(readRepo('docs/PUBLISHING.md'));
    assert.deepEqual([...plan.table].filter(([, yes]) => !yes).map(([name]) => name).sort(), ['bmk-api', 'bmk-cli', 'bmk-sources', 'bmk-wasm']);
    const custody = readRepo('crates/bmk-custody/Cargo.toml').replace('publish = true', 'publish = false');
    const found = publishFindings(...repoWith({ 'crates/bmk-custody/Cargo.toml': custody }));
    assert.ok(found.includes('publish: crates/bmk-custody/Cargo.toml does not publish bmk-custody, docs/PUBLISHING.md says otherwise'), found.join('\n'));
    assert.ok(found.includes('publish: bmk-ops uses bmk-custody, which is not published'), found.join('\n'));
});

test('DERIVED: what docs/PUBLISHING.md and the manifests say agrees with the dependency graph and the CI; the published crates keep the workspace\'s lints', () => {
    const manifests = FILES.filter((f) => /^crates\/[^/]+\/Cargo\.toml$/.test(f)).map((f) => manifestOf(readRepo(f)));
    const order = publishingPlan(readRepo('docs/PUBLISHING.md')).order;
    for (const m of manifests.filter((x) => x.published)) {
        for (const dep of m.uses) assert.ok(order.indexOf(dep) < order.indexOf(m.name), `${dep} before ${m.name}`);
        assert.equal(m.lints.unsafe_code, manifestOf(readRepo('Cargo.toml')).workspaceLints.unsafe_code, m.name);
    }
    // Every crate the workspace declares is in crates/, and the CI packages what says publish = true.
    const members = [...readRepo('Cargo.toml').matchAll(/^\s+"crates\/(bmk-[a-z]+)",$/gm)].map((m) => m[1]).sort();
    assert.deepEqual(members, manifests.map((m) => m.name).sort());
    assert.match(readRepo('scripts/ci.sh'), /grep -qx 'publish = true' "\$manifest"/);
    assert.match(readRepo('scripts/ci.sh'), /cargo package --locked --allow-dirty "\$\{packages\[@\]\}"/);
    assert.match(readRepo('scripts/ci.sh'), /RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps "\$\{packages\[@\]\}"/);
});

// The release the published records are held to (scripts/audit3-claims.test.mjs and
// scripts/audit3-published.test.mjs): a version prepared, and the very commit of its tag, have
// nothing published.
test('PASSING: after its tag a version holds the records to it; being prepared, to the release tagged before', () => {
    assert.equal(releaseHeld('0.1.4', ['v0.1.2', 'v0.1.3', 'v0.1.4']), 'v0.1.4');
    assert.equal(releaseHeld('0.1.4', ['v0.1.2', 'v0.1.3']), 'v0.1.3');
});

test('BREAKING: past the tag, the records of the release before are no longer accepted; a version with no tag and not after the last one holds none', () => {
    assert.notEqual(releaseHeld('0.1.4', ['v0.1.3', 'v0.1.4'], []), 'v0.1.3');
    assert.equal(releaseHeld('0.1.2', ['v0.1.1', 'v0.1.3']), null);
    assert.equal(releaseHeld('0.1.4', []), null);
    assert.equal(releaseHeld('0.1.0', ['v0.1.0'], ['v0.1.0']), null);
});

test('NEUTRAL: a tag that names no release changes nothing, on the commit or elsewhere', () => {
    assert.equal(releaseHeld('0.1.4', ['v0.1.3', 'v0.2.0-rc1', 'wasm-test', 'v9']), 'v0.1.3');
    assert.equal(releaseHeld('0.1.4', ['v0.1.3', 'v0.1.4', 'wasm-test'], ['wasm-test']), 'v0.1.4');
});

test('INVERSE: on the commit its tag names, a version holds the records of the release before, whatever was tagged after', () => {
    assert.equal(releaseHeld('0.1.4', ['v0.1.3', 'v0.1.4'], ['v0.1.4']), 'v0.1.3');
    assert.equal(releaseHeld('0.1.3', ['v0.1.4', 'v0.1.3', 'v0.1.2'], ['v0.1.3']), 'v0.1.2');
    assert.equal(releaseHeld('0.1.3', ['v0.1.4', 'v0.1.3']), 'v0.1.3');
});

test('DERIVED: releases are ordered by number, and the records of this repository are those of the release it is held to', () => {
    assert.equal(releaseHeld('0.1.11', ['v0.1.10', 'v0.1.9']), 'v0.1.10');
    const held = releaseHeld(kitVersion(readRepo('Cargo.toml')), releaseTags(), tagsAtHead());
    assert.equal(JSON.parse(readRepo('scripts/audit3-data/release.json')).tag, held);
});

// The release the record of the site is of (scripts/audit3-published.test.mjs): the site deploys only
// once main's CI is green past the tag, so its record may be one release behind until then.
const RELEASES = ['v0.1.3', 'v0.1.4', 'v0.1.5'];
const holding = (...tags) => (tag) => tags.includes(tag);

test('PASSING: a site deployed from a commit that holds the release\'s tag is a site of the release', () => {
    assert.equal(siteRecordHeld('v0.1.5', RELEASES, holding('v0.1.3', 'v0.1.4', 'v0.1.5')), 'release');
});

test('BREAKING: a site two releases behind, or holding no release, is no record the tests accept', () => {
    assert.equal(siteRecordHeld('v0.1.5', RELEASES, holding('v0.1.3')), null);
    assert.equal(siteRecordHeld('v0.1.5', RELEASES, holding()), null);
    assert.equal(siteRecordHeld('v0.1.3', ['v0.1.3'], holding()), null, 'nothing before the first release');
});

test('NEUTRAL: a tag that names no release does not count as the release before', () => {
    const tags = [...RELEASES, 'v0.1.5-rc1', 'wasm-test', 'v9'];
    assert.equal(siteRecordHeld('v0.1.5', tags, holding('v0.1.4', 'v0.1.5-rc1', 'wasm-test')), 'previous');
    assert.equal(siteRecordHeld('v0.1.5', tags, holding('v0.1.3', 'v0.1.5-rc1', 'wasm-test', 'v9')), null);
});

test('INVERSE: a site deployed before the release\'s tag, from a commit of the release before, is one release behind', () => {
    assert.equal(siteRecordHeld('v0.1.5', RELEASES, holding('v0.1.3', 'v0.1.4')), 'previous');
    assert.equal(siteRecordHeld('v0.1.10', ['v0.1.9', 'v0.1.10'], holding('v0.1.9')), 'previous', 'releases ordered by number');
});

test('DERIVED: the record of this repository\'s site is of the release it is held to or of the one before', () => {
    const site = JSON.parse(readRepo('scripts/audit3-data/site.json'));
    const release = JSON.parse(readRepo('scripts/audit3-data/release.json')).tag;
    const holds = (tag) => spawnSync('git', ['-C', ROOT, 'merge-base', '--is-ancestor', tag, site.built_from]).status === 0;
    assert.notEqual(siteRecordHeld(release, releaseTags(), holds), null);
});

// ---- The README: what a reader meets first.

const README = readRepo('README.md');

test('PASSING: the README has a badge for each check of the CI, contents for its sections, a way back to the top from each, one command a block, and its pictures exist', () => {
    assert.deepEqual(readmeFindings(README, BOTH), []);
    assert.deepEqual(BOTH.flatMap(ciCheckNames).sort(), ['build', 'clippy', 'deny', 'desktop (macos-15)', 'desktop (ubuntu-24.04)', 'fmt', 'repo', 'test', 'vectors', 'wasm', 'web']);
});

test('BREAKING: a check with no badge, a badge of no check, a section out of the contents, an entry to no section, no way back, two commands in a block, a picture that is not there: each found', () => {
    const faults = (changed, exists) => readmeFindings(changed, BOTH, exists);
    assert.deepEqual(faults(README.replace(/^\[!\[fmt\].*\n/m, '')), ['readme: no badge for the CI check fmt']);
    assert.deepEqual(faults(README.replace('nameFilter=fmt&', 'nameFilter=coverage&')), ['readme: no badge for the CI check fmt', 'readme: a badge for coverage, which the CI does not run']);
    assert.deepEqual(faults(README.replace('* [Read more](#read-more)\n', '')), ['readme: the contents do not list #read-more']);
    assert.deepEqual(faults(README.replace('## Read more', '## Further reading')), ['readme: the contents do not list #further-reading', 'readme: the contents list #read-more, which is no section']);
    assert.deepEqual(faults(README.replace('[Back to top](#btc-migration-kit)\n\n## The four levels', '## The four levels')), ['readme: the section What it is does not end with the way back to the top']);
    assert.match(faults(README.replace('```\nbmk vectors\n```', '```\nbmk vectors\nbmk --help\n```')).join(), /^readme: the block at line \d+ holds 2 commands, not one$/);
    assert.match(faults(README.replace('Build the four programs:\n\n```', '### Programs\n\n```').replace('  * [Example](#example)\n', '  * [Programs](#programs)\n  * [Example](#example)\n')).join(), /^readme: the block at line \d+ has no line that says what it does$/);
    assert.deepEqual(faults(README, (p) => p !== 'web/shots/migrate-report.webp'), ['readme: the picture web/shots/migrate-report.webp is not in the repository']);
});

test('NEUTRAL: a command written over several lines is one command, a badge is not looked up on disk, and words may change', () => {
    assert.match(README, / \\\n {4}--facts/);
    const reworded = README.replace('Open-source tools for Bitcoin wallets.', 'Other words.');
    assert.notEqual(reworded, README);
    assert.deepEqual(readmeFindings(reworded, BOTH), []);
    const asked = [];
    readmeFindings(README, BOTH, (p) => asked.push(p) > 0);
    assert.deepEqual(asked, ['web/logo.svg', 'web/shots/migrate-report.webp']);
});

test('INVERSE: from the CI to the README: a job added to the workflow asks for its badge, a runner taken away leaves a badge of no check', () => {
    assert.deepEqual(readmeFindings(README, [`${WORKFLOW}\n  coverage:\n    runs-on: ubuntu-24.04\n`, DESKTOP]), ['readme: no badge for the CI check coverage']);
    const oneRunner = DESKTOP.replace('os: [ubuntu-24.04, macos-15]', 'os: [ubuntu-24.04]');
    assert.deepEqual(readmeFindings(README, [WORKFLOW, oneRunner]), ['readme: a badge for desktop (macos-15), which the CI does not run']);
});

test('DERIVED: the README is short, names what the repository holds (the four codes of the core, the licence, the crate and the package of its badges) and leads to each page its detail went to', () => {
    assert.ok(README.split('\n').length < 300, 'a page, not a manual');
    const level = readRepo('crates/bmk-core/src/level.rs');
    for (const code of ['EXPOSED_AT_REST', 'EXPOSED_ON_SPEND', 'UNDETERMINED', 'NOT_EXPOSED']) {
        assert.ok(README.includes(`| \`${code}\` |`), code);
        assert.ok(level.includes(`"${code}"`), code);
    }
    assert.match(readRepo('Cargo.toml'), /^license = "MIT OR Apache-2\.0"$/m);
    assert.ok(PUBLISHED.includes('bmk-core') && README.includes('img.shields.io/crates/v/bmk-core'));
    assert.ok(README.includes(`img.shields.io/npm/v/${encodeURIComponent(JSON.parse(readRepo('wasm/package.json')).name)}`));
    for (const page of ['what-it-does', 'scanning', 'migration', 'site', 'verification', 'layout']) assert.ok(README.includes(`](docs/developers/${page}.md)`), page);
});

// The words the registries find the packages by (crates.io keywords, npm keywords).
const keywordsOf = (text) => [...(manifestOf(text).field('keywords') ?? '').matchAll(/"([^"]*)"/g)].map((m) => m[1]);
const withKeywords = (file, from, to) => {
    const text = readRepo(file);
    assert.ok(text.includes(from), `${file} holds ${from}`);
    return repoWith({ [file]: text.replace(from, to) });
};

test('PASSING: every published crate and the npm package carry keywords their registry finds, bip362 wherever BIP 362 is named', () => {
    assert.deepEqual(keywordFindings(FILES, readRepo), []);
    for (const crate of ['bmk-core', 'bmk-inputs', 'bmk-scan']) assert.ok(keywordsOf(readRepo(`crates/${crate}/Cargo.toml`)).includes(SEARCH_TERM), crate);
    assert.ok(JSON.parse(readRepo('wasm/package.json')).keywords.includes(SEARCH_TERM));
});

test('BREAKING: a keyword crates.io or npm would not find as written, a repeat, a claim, BIP 362 named without bip362: each found', () => {
    const core = 'keywords = ["bitcoin", "bip362", "public-key", "exposure", "quantum"]';
    const cases = [
        ['keywords = ["bitcoin", "bip362", "public key", "exposure", "quantum"]', 'has the keyword "public key"'],
        ['keywords = ["bitcoin", "bip362", "Public-Key", "exposure", "quantum"]', 'has the keyword "Public-Key"'],
        ['keywords = ["bitcoin", "bip362", "public-key-exposure-levels", "exposure", "quantum"]', 'has the keyword "public-key-exposure-levels"'],
        ['keywords = ["bitcoin", "bip362", "362bip", "exposure", "quantum"]', 'has the keyword "362bip"'],
        ['keywords = ["bitcoin", "bip362", "bitcoin", "exposure", "quantum"]', 'repeats bitcoin'],
        ['keywords = ["bitcoin", "bip362", "public-key", "exposure", "quantum-safe"]', 'a protection the levels do not give'],
        ['keywords = ["bitcoin", "public-key", "exposure", "quantum"]', 'names BIP 362 but not the keyword bip362'],
    ];
    for (const [to, says] of cases) {
        const found = keywordFindings(...withKeywords('crates/bmk-core/Cargo.toml', core, to));
        assert.equal(found.length, 1, to);
        assert.ok(found[0].startsWith('keywords: crates/bmk-core/Cargo.toml ') && found[0].includes(says), found[0]);
    }
});

test('NEUTRAL: an internal crate, and a published crate whose description does not name BIP 362, are held to no search term', () => {
    // bmk-cli is not published: its keywords, whatever they are, are not the registries'.
    const cli = readRepo('crates/bmk-cli/Cargo.toml').replace(/^description = .*$/m, (d) => `${d}\nkeywords = ["Not A Keyword", "x", "x"]`);
    assert.deepEqual(keywordFindings(...repoWith({ 'crates/bmk-cli/Cargo.toml': cli })), []);
    // bmk-transport moves PSBTs: its description does not name BIP 362, nor need its keywords.
    assert.ok(!/BIP 362/.test(manifestOf(readRepo('crates/bmk-transport/Cargo.toml')).field('description')));
    assert.ok(!keywordsOf(readRepo('crates/bmk-transport/Cargo.toml')).includes(SEARCH_TERM));
    // The check reads and changes nothing: the same findings twice, the files as they were.
    const before = readRepo('crates/bmk-core/Cargo.toml');
    assert.deepEqual(keywordFindings(FILES, readRepo), keywordFindings(FILES, readRepo));
    assert.equal(readRepo('crates/bmk-core/Cargo.toml'), before);
});

test('INVERSE: the npm package, the other registry, is held to the same rules as the crates', () => {
    const pkg = JSON.parse(readRepo('wasm/package.json'));
    const as = (keywords) => repoWith({ 'wasm/package.json': JSON.stringify({ ...pkg, keywords }, null, 2) });
    assert.deepEqual(keywordFindings(...as(pkg.keywords.filter((k) => k !== SEARCH_TERM))), ['keywords: wasm/package.json names BIP 362 but not the keyword bip362']);
    assert.deepEqual(keywordFindings(...as([...pkg.keywords, 'Bitcoin Wallet'])), ['keywords: wasm/package.json has the keyword "Bitcoin Wallet", which its registry does not find as written']);
    assert.deepEqual(keywordFindings(...as([...pkg.keywords, 'wasm'])), ['keywords: wasm/package.json repeats wasm']);
    // And the way back: the package without its keywords loses the search term, the crates keep theirs.
    const found = keywordFindings(...as(undefined));
    assert.deepEqual(found, ['keywords: wasm/package.json names BIP 362 but not the keyword bip362']);
});

test('DERIVED: the shapes match crates.io and npm, the keywords from before this change are found, and the published keywords are the ones this change sets', () => {
    for (const ok of ['bitcoin', 'bip362', 'audit-log', 'c++', 'snake_case', 'a'.repeat(20)]) assert.ok(CRATES_KEYWORD.test(ok), ok);
    for (const no of ['', '1bip', 'a'.repeat(21), 'two words', 'Bitcoin', 'caf\u00e9']) assert.ok(!CRATES_KEYWORD.test(no), no);
    for (const ok of ['bip-362', 'public-key-exposure', 'wasm']) assert.ok(NPM_KEYWORD.test(ok), ok);
    for (const no of ['-bip', 'bip-', 'Bip', 'two words']) assert.ok(!NPM_KEYWORD.test(no), no);
    // The keywords before this change: bmk-inputs named BIP 362 without bip362, which the check now finds.
    const old = withKeywords('crates/bmk-inputs/Cargo.toml', 'keywords = ["bitcoin", "bip362", "descriptor", "xpub", "wallet"]', 'keywords = ["bitcoin", "descriptor", "xpub", "bip380", "wallet"]');
    assert.deepEqual(keywordFindings(...old), ['keywords: crates/bmk-inputs/Cargo.toml names BIP 362 but not the keyword bip362']);
    // The keywords as published next, crate by crate, five at most (crates.io refuses a sixth).
    const expected = {
        'bmk-core': ['bitcoin', 'bip362', 'public-key', 'exposure', 'quantum'],
        'bmk-inputs': ['bitcoin', 'bip362', 'descriptor', 'xpub', 'wallet'],
        'bmk-scan': ['bitcoin', 'bip362', 'scanner', 'exposure', 'wallet'],
        'bmk-plan': ['bitcoin', 'migration', 'psbt', 'wallet', 'bip362'],
        'bmk-psbt': ['bitcoin', 'psbt', 'bip174', 'bip370', 'signer'],
        'bmk-transport': ['bitcoin', 'psbt', 'qr-code', 'ur', 'bbqr'],
        'bmk-finalize': ['bitcoin', 'psbt', 'finalize', 'bip362', 'migration'],
        'bmk-custody': ['bitcoin', 'custody', 'bip362', 'audit-log', 'policy'],
        'bmk-ops': ['bitcoin', 'bip362', 'migration', 'wallet', 'psbt'],
    };
    for (const [crate, keywords] of Object.entries(expected)) {
        assert.deepEqual(keywordsOf(readRepo(`crates/${crate}/Cargo.toml`)), keywords, crate);
        assert.ok(keywords.length <= 5, crate);
    }
});

// ---- The kit's name in every description (what crates.io, npm, docs.rs and the stores show), and
// the version the kit's crates are pinned at.

const descriptionOf = (file) => (file.endsWith('.json') ? JSON.parse(readRepo(file)).description : JSON.parse(manifestOf(readRepo(file)).field('description')));
const withDescription = (file, from, to) => {
    const text = readRepo(file);
    assert.ok(text.includes(from), `${file} holds ${from}`);
    return repoWith({ [file]: text.replace(from, to) });
};

test('PASSING: every crate, the window and the npm package name the kit BTC Migration Kit in their description, and no other way', () => {
    assert.deepEqual(brandFindings(FILES, readRepo), []);
    const described = DESCRIBED(FILES);
    assert.equal(described.length, 15, described.join(', '));
    assert.ok(described.includes('wasm/package.json') && described.includes('desktop/src-tauri/Cargo.toml'));
    for (const f of described) assert.ok(descriptionOf(f).includes(BRAND), f);
});

test('BREAKING: the repository\'s name, "the migration kit", the name in another case, or no name at all in a description: each found, naming the file', () => {
    const core = 'the core of BTC Migration Kit:';
    const cases = [
        ['the core of btc-migration-kit:', ['does not name BTC Migration Kit', 'names the kit "btc-migration-kit"']],
        ['the core of the migration kit:', ['does not name BTC Migration Kit', 'names the kit "migration kit"']],
        ['the core of BTC migration kit:', ['does not name BTC Migration Kit', 'names the kit "BTC migration kit"']],
        ['the core of btcmigrationkit:', ['does not name BTC Migration Kit', 'names the kit "btcmigrationkit"']],
        ['the core:', ['does not name BTC Migration Kit']],
        ['the core of BTC Migration Kit, the migration kit:', ['names the kit "migration kit"']],
    ];
    for (const [to, says] of cases) {
        const found = brandFindings(...withDescription('crates/bmk-core/Cargo.toml', core, to));
        assert.equal(found.length, says.length, `${to}: ${found.join(' | ')}`);
        says.forEach((s, i) => assert.ok(found[i].startsWith('brand: the description of crates/bmk-core/Cargo.toml ') && found[i].includes(s), found[i]));
    }
    // A package file that cannot be read is said, not skipped.
    assert.deepEqual(brandFindings(...repoWith({ 'wasm/package.json': '{ not json' })), ['brand: wasm/package.json cannot be read as JSON']);
});

test('NEUTRAL: the rest of a description is free, the kit\'s commands and crates keep their names, and the check changes nothing', () => {
    const reworded = withDescription('crates/bmk-transport/Cargo.toml', 'with every decoder bounded before it allocates', 'every decoder bounded first');
    assert.deepEqual(brandFindings(...reworded), []);
    // bmk-custody names its own command and bmk-ops the bmk command: names of programs, not of the kit.
    assert.match(descriptionOf('crates/bmk-custody/Cargo.toml'), /the bmk-custody command/);
    assert.match(descriptionOf('crates/bmk-ops/Cargo.toml'), /the bmk command/);
    for (const name of ['bmk-core', 'bmk-custody', 'bmk', 'BTC', 'migration', 'a migration of a wallet']) assert.doesNotMatch(name, OTHER_NAMES, name);
    // The keywords, the version and the publication read the same descriptions and still hold.
    assert.deepEqual(keywordFindings(FILES, readRepo), []);
    assert.deepEqual(publishFindings(FILES, readRepo), []);
    const before = readRepo('wasm/package.json');
    assert.deepEqual(brandFindings(FILES, readRepo), brandFindings(FILES, readRepo));
    assert.equal(readRepo('wasm/package.json'), before);
});

test('INVERSE: the other surfaces, the npm package and the window, are held as the crates are', () => {
    const pkg = JSON.parse(readRepo('wasm/package.json'));
    const npm = (description) => brandFindings(...repoWith({ 'wasm/package.json': JSON.stringify({ ...pkg, description }, null, 2) }));
    assert.deepEqual(npm(pkg.description.replace(BRAND, 'btc-migration-kit')), ['brand: the description of wasm/package.json does not name BTC Migration Kit', 'brand: the description of wasm/package.json names the kit "btc-migration-kit", not BTC Migration Kit']);
    assert.deepEqual(npm(undefined), ['brand: the description of wasm/package.json does not name BTC Migration Kit']);
    const window = withDescription('desktop/src-tauri/Cargo.toml', 'The window of BTC Migration Kit:', 'The window of the migration kit:');
    assert.deepEqual(brandFindings(...window), ['brand: the description of desktop/src-tauri/Cargo.toml does not name BTC Migration Kit', 'brand: the description of desktop/src-tauri/Cargo.toml names the kit "migration kit", not BTC Migration Kit']);
    // And an internal crate, which no registry shows, is held all the same: docs.rs and a reader of the repository see it.
    assert.equal(brandFindings(...withDescription('crates/bmk-cli/Cargo.toml', "of BTC Migration Kit's", 'of the')).length, 1);
});

test('DERIVED: the descriptions are the name the site, the window and the installer give the kit, and the findings run in the repository\'s check', () => {
    const conf = JSON.parse(readRepo('desktop/src-tauri/tauri.conf.json'));
    assert.equal(conf.productName, BRAND);
    assert.match(readRepo('web/learn.mjs'), /^export const BRAND = 'BTC Migration Kit';$/m);
    assert.match(readRepo('docs/RELEASING.md'), /product-name="BTC Migration Kit"/);
    // Before this change: crates/npm wrote btc-migration-kit or the migration kit, which the check finds.
    const old = withDescription('crates/bmk-plan/Cargo.toml', 'Migration planner of BTC Migration Kit:', 'Migration planner of the btc-migration-kit:');
    assert.equal(brandFindings(...old).length, 2);
    assert.match(readRepo('scripts/repo-checks.mjs'), /out\.push\(\.\.\.brandFindings\(files,/);
});

test('PASSING: every bmk-* dependency that states a version states the kit\'s, in the workspace, the crates and the window', () => {
    assert.deepEqual(pinFindings(FILES, readRepo, VERSION), []);
    const pins = [...CARGO.matchAll(/^(bmk-[a-z]+) = \{ path = "crates\/\1", version = "([^"]+)" \}$/gm)];
    assert.equal(pins.length, 10, 'the workspace pins its ten library crates');
    for (const m of pins) assert.equal(m[2], VERSION, m[1]);
    assert.match(readRepo('crates/bmk-cli/Cargo.toml'), new RegExp(`^bmk-api = \\{ path = "\\.\\./bmk-api", version = "${VERSION.replaceAll('.', '\\.')}" \\}$`, 'm'));
});

test('BREAKING: a pin left at the version before, in the workspace or in a crate, is found and named', () => {
    const at = `version = "${VERSION}"`;
    const stale = repoWith({ 'Cargo.toml': CARGO.replace(`bmk-scan = { path = "crates/bmk-scan", ${at} }`, 'bmk-scan = { path = "crates/bmk-scan", version = "0.1.4" }') });
    assert.deepEqual(pinFindings(...stale, VERSION), [`version: Cargo.toml pins bmk-scan at 0.1.4, not the kit's ${VERSION}`]);
    const cli = readRepo('crates/bmk-cli/Cargo.toml').replace(`bmk-api = { path = "../bmk-api", ${at} }`, 'bmk-api = { path = "../bmk-api", version = "0.1.3" }');
    assert.deepEqual(pinFindings(...repoWith({ 'crates/bmk-cli/Cargo.toml': cli }), VERSION), [`version: crates/bmk-cli/Cargo.toml pins bmk-api at 0.1.3, not the kit's ${VERSION}`]);
});

test('NEUTRAL: a dependency without a version, by the workspace or by path alone, and the crates of others are held to nothing', () => {
    assert.match(readRepo('crates/bmk-ops/Cargo.toml'), /^bmk-core = \{ workspace = true \}$/m);
    assert.deepEqual(pinFindings(...repoWith({ 'crates/bmk-ops/Cargo.toml': readRepo('crates/bmk-ops/Cargo.toml').replace('bmk-core = { workspace = true }', 'bmk-core.workspace = true') }), VERSION), []);
    const pathOnly = readRepo('crates/bmk-cli/Cargo.toml').replace(/^bmk-api = .*$/m, 'bmk-api = { path = "../bmk-api" }');
    assert.deepEqual(pinFindings(...repoWith({ 'crates/bmk-cli/Cargo.toml': pathOnly }), VERSION), []);
    // bitcoin 0.32.11 and serde 1.0 are not the kit's crates.
    assert.ok(/^bitcoin = \{ version = "0\.32/m.test(CARGO));
    assert.deepEqual(pinFindings(FILES, readRepo, null), []);
});

test('INVERSE: moving the kit\'s version without its pins is caught, and moving both together is not', () => {
    const next = '9.9.9';
    assert.equal(pinFindings(FILES, readRepo, next).length, 11, 'the ten of the workspace and bmk-cli\'s bmk-api');
    const moved = Object.fromEntries(['Cargo.toml', 'crates/bmk-cli/Cargo.toml'].map((f) => [f, readRepo(f).replaceAll(`version = "${VERSION}"`, `version = "${next}"`)]));
    assert.deepEqual(pinFindings(...repoWith(moved), next), []);
});

test('DERIVED: the version is one everywhere the release procedure states it: workspace, pins, lock files, window, npm package, module, site', () => {
    assert.deepEqual(versionFindings(FILES, readRepo, VERSION), []);
    for (const lock of ['Cargo.lock', 'desktop/src-tauri/Cargo.lock', 'fuzz/Cargo.lock']) {
        // The fuzz targets' own package (bmk-fuzz, 0.0.0) is never published and states no version of the kit.
        const kit = [...readRepo(lock).matchAll(/^name = "(bmk-[a-z]+)"\nversion = "([^"]+)"$/gm)].filter((m) => m[1] !== 'bmk-fuzz');
        assert.ok(kit.length >= 9, lock);
        for (const m of kit) assert.equal(m[2], VERSION, `${lock}: ${m[1]}`);
    }
    assert.equal(JSON.parse(readRepo('wasm/package.json')).version, VERSION);
    for (const dir of ['pkg', 'pkg-page']) {
        const wasm = readFileSync(join(ROOT, 'wasm', dir, 'bmk_wasm_bg.wasm'));
        assert.ok(wasm.includes(Buffer.from(`"module_version": "${VERSION}"`)) || wasm.includes(Buffer.from(VERSION)), `wasm/${dir} states ${VERSION}`);
    }
    assert.match(readRepo('web/download.mjs'), new RegExp(`RELEASE = \\{ version: '${VERSION.replaceAll('.', '\\.')}'`));
    assert.match(readRepo('docs/guide/install.md'), new RegExp(`btc-migration-kit_${VERSION.replaceAll('.', '\\.')}_macos_universal\\.dmg`));
});
