// Audit 3, perimeter "publication": what the public is served is what the repository holds.
//
//   node --test scripts/audit3-published.test.mjs
//
// The network is not read here. scripts/audit3-data/ holds what crates.io, npm, GitHub, the site and
// the documentation served on 2026-12-13, and again once 0.1.3 was published (2026-12-14), recorded by
// scripts/audit3-record.mjs, whose header says how to record each file again. Each test holds a
// record against the repository: the tags of the library (the crates and the npm package as last
// published) and of the release read through git, the site and the documentation built from the
// commits they were published from. A record that no longer matches is either a publication that moved (record again and
// look) or a real difference.
//
// Five classes: PASSING (what is published is the tag's), BREAKING (an altered archive, sums or
// signature is caught by the same comparison), NEUTRAL (what an archive leaves out or adds is only
// what cargo leaves out or writes), INVERSE (the other way: the site and the documentation built
// here against what is served), DERIVED (the module's SHA-256 is one value from the tag to the page).

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { releaseHeld, releaseTags, siteRecordHeld, tagsAtHead } from './repo-checks.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const DATA = join(ROOT, 'scripts', 'audit3-data');
const record = (name) => JSON.parse(readFileSync(join(DATA, name), 'utf8'));
/** The tag of the crates and of the npm package as last published and recorded. */
const TAG = `v${record('crates.json').version}`;
/** The release as last published and recorded, its version, and the commit of its tag. */
const RELEASE = record('release.json').tag;
const V = RELEASE.slice(1);
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const git = (...args) => execFileSync('git', ['-C', ROOT, ...args], { maxBuffer: 1 << 28 });
const TAG_COMMIT = git('rev-parse', `${TAG}^{commit}`).toString().trim();
const RELEASE_COMMIT = git('rev-parse', `${RELEASE}^{commit}`).toString().trim();

/** The tag's tree under a folder: path -> { mode, read() }, a symbolic link read through to the file it names. */
function tagTree(folder) {
    const out = new Map();
    for (const line of git('ls-tree', '-r', TAG, `${folder}/`).toString().trim().split('\n')) {
        const [meta, path] = line.split('\t');
        const mode = meta.split(' ')[0];
        const read = () => {
            const blob = git('show', `${TAG}:${path}`);
            return mode === '120000' ? git('show', `${TAG}:${join(dirname(path), blob.toString()).replaceAll('\\', '/')}`) : blob;
        };
        out.set(path.slice(folder.length + 1), { mode, read });
    }
    return out;
}

/** What cargo writes into an archive itself: the normalized manifest, the lock file, the commit it packaged. */
const CARGO_WRITES = ['Cargo.toml', 'Cargo.lock', '.cargo_vcs_info.json'];

/** Every difference between a crate as crates.io serves it and the tag: an empty list means the same sources. */
function crateDifferences(name, crate) {
    const found = [];
    const tree = tagTree(`crates/${name}`);
    if (crate.registry.checksum !== crate.archive_sha256) found.push('the archive downloaded is not the one the registry lists');
    if (crate.registry.yanked) found.push('yanked');
    if (crate.vcs_info?.git?.sha1 !== TAG_COMMIT) found.push(`packaged from ${crate.vcs_info?.git?.sha1}, not from the tag`);
    if (crate.vcs_info?.git?.dirty) found.push('packaged from a tree with changes not committed');
    if (crate.vcs_info?.path_in_vcs !== `crates/${name}`) found.push(`packaged from ${crate.vcs_info?.path_in_vcs}`);
    for (const [path, digest] of Object.entries(crate.files)) {
        if (CARGO_WRITES.includes(path)) continue;
        const source = tree.get(path === 'Cargo.toml.orig' ? 'Cargo.toml' : path);
        if (!source) found.push(`${path}: not in the tag`);
        else if (sha256(source.read()) !== digest) found.push(`${path}: differs from the tag`);
    }
    return found;
}

test('PASSING: the nine crates of crates.io, as last published, hold the sources of their tag, file by file, and a clean clone of the tag packages to the very archives the registry serves', () => {
    const { crates, repackaged } = record('crates.json');
    assert.deepEqual(Object.keys(crates), ['bmk-core', 'bmk-inputs', 'bmk-scan', 'bmk-plan', 'bmk-psbt', 'bmk-transport', 'bmk-finalize', 'bmk-custody', 'bmk-ops']);
    for (const [name, crate] of Object.entries(crates)) {
        assert.deepEqual(crateDifferences(name, crate), [], name);
        assert.deepEqual(crate.top_level, [`${name}-${TAG.slice(1)}`], `${name}: one folder in the archive`);
        // cargo package of a clone of the tag, by cargo 1.92.0: the same bytes as the registry's archive,
        // its generated Cargo.toml and Cargo.lock included.
        assert.equal(repackaged.sha256[name], crate.registry.checksum, `${name}: repackaged from the tag`);
        const dependencyTables = crate.manifest.split(/^(?=\[)/m).filter((section) => /^\[(target\.[^\]]+\.)?(dev-|build-)?dependencies[.\]]/.test(section));
        assert.ok(dependencyTables.length > 0, `${name}: its dependency tables are read`);
        for (const table of dependencyTables) assert.doesNotMatch(table, /^\s*(path|git)\s*=/m, `${name}: every dependency of the published manifest is a registry one`);
    }
    assert.equal(repackaged.commit, TAG_COMMIT);
});

test('BREAKING: a crate whose file was changed, added, or packaged from another commit or from uncommitted changes is caught by that comparison', () => {
    const { crates } = record('crates.json');
    const core = () => structuredClone(crates['bmk-core']);
    const changed = core();
    changed.files['src/lib.rs'] = sha256('another lib.rs');
    assert.deepEqual(crateDifferences('bmk-core', changed), ['src/lib.rs: differs from the tag']);
    const added = core();
    added.files['build.rs'] = sha256('fn main() {}');
    assert.deepEqual(crateDifferences('bmk-core', added), ['build.rs: not in the tag']);
    const elsewhere = core();
    elsewhere.vcs_info.git.sha1 = 'b975955000000000000000000000000000000000';
    elsewhere.vcs_info.git.dirty = true;
    assert.equal(crateDifferences('bmk-core', elsewhere).length, 2);
    const swapped = core();
    swapped.archive_sha256 = sha256('another archive');
    assert.deepEqual(crateDifferences('bmk-core', swapped), ['the archive downloaded is not the one the registry lists']);
});

// What a crate's archive may leave out of its folder: its tests, and the configuration of the linter
// (clippy.toml, since 0.2.0 in bmk-transport), which no build reads. Anything else left out is a source
// the published crate lacks.
const LINTER_CONFIGURATION = 'clippy.toml';
function leftOutOfArchive(tree, publishedPaths) {
    const leftOut = [];
    for (const path of tree.keys()) {
        const isPublished = publishedPaths.includes(path);
        const isTest = path.startsWith('tests/');
        const isLinterConfiguration = path === LINTER_CONFIGURATION;
        if (!isPublished && !isTest && !isLinterConfiguration) {
            leftOut.push(path);
        }
    }
    return leftOut;
}

test('BREAKING: a source left out of an archive is caught; the tests and the linter configuration are not counted', () => {
    const tree = new Map([['src/lib.rs', null], ['src/frames.rs', null], ['tests/frames.rs', null], [LINTER_CONFIGURATION, null]]);
    assert.deepEqual(leftOutOfArchive(tree, ['src/lib.rs', 'src/frames.rs']), []);
    assert.deepEqual(leftOutOfArchive(tree, ['src/lib.rs']), ['src/frames.rs']);
    assert.deepEqual(leftOutOfArchive(new Map([['src/clippy.toml', null]]), []), ['src/clippy.toml'], 'only the folder\'s own linter configuration');
});

// Since 0.1.3 bmk-custody carries its build script, which writes the Windows version resource of
// bmk-custody.exe and nothing for another target (crates/bmk-custody/windows-resource.rs,
// crates/bmk-custody/tests/windows_resource.rs); the eight others have none.
test('NEUTRAL: an archive adds only what cargo writes, leaves out only the tests, and no published crate has a build script but bmk-custody\'s, the Windows version resource', () => {
    const { crates } = record('crates.json');
    for (const [name, crate] of Object.entries(crates)) {
        const tree = tagTree(`crates/${name}`);
        const published = Object.keys(crate.files);
        assert.deepEqual(leftOutOfArchive(tree, published), [], `${name}: left out of the archive`);
        const written = published.filter((path) => !tree.has(path) && path !== 'Cargo.toml.orig');
        assert.deepEqual(written.filter((path) => !CARGO_WRITES.includes(path)), [], `${name}: written into the archive`);
        if (name === 'bmk-custody') {
            assert.ok(published.includes('build.rs') && published.includes('windows-resource.rs'), `${name}: its build script and the file it includes`);
            assert.match(crate.manifest, /^build = "build\.rs"$/m, `${name}: its build script named in the published manifest`);
            assert.match(tree.get('build.rs').read().toString(), /^include!\("windows-resource\.rs"\);$/m, `${name}: the build script is the version resource's`);
        } else {
            assert.ok(!published.includes('build.rs'), `${name}: no build script`);
            assert.match(crate.manifest, /^build = false$/m, `${name}: build = false in the published manifest`);
        }
        assert.equal(crate.registry.license, 'MIT OR Apache-2.0');
    }
});

test('PASSING: the npm package @btcmigrationkit/wasm, as last published, is the folder wasm/ of its tag, file by file, with no install script and no dependency', () => {
    const npm = record('npm.json');
    assert.equal(npm.latest, TAG.slice(1));
    assert.equal(npm.dist.integrity, `sha512-${npm.archive_sha512_base64}`, 'the archive downloaded is the one the registry lists');
    assert.equal(npm.dist.shasum, npm.archive_sha1);
    assert.deepEqual(npm.top_level, ['package']);
    const declared = JSON.parse(git('show', `${TAG}:wasm/package.json`).toString());
    assert.deepEqual(Object.keys(npm.files).sort(), [...declared.files, 'package.json', 'README.md', 'LICENSE-MIT', 'LICENSE-APACHE'].filter((v, i, a) => a.indexOf(v) === i).sort());
    for (const [path, digest] of Object.entries(npm.files)) assert.equal(digest, sha256(git('show', `${TAG}:wasm/${path}`)), path);
    assert.equal(npm.scripts, null, 'no script runs at install');
    assert.equal(npm.dependencies, null);
});

// npm serves the module of the library's tag, the site that of the commit it was deployed from: each
// chain holds on its own, and when npm carries the release's version they are one module.
test('DERIVED: the module has one SHA-256 from its tag to npm, the manifest of the tag, its rebuild from a clean clone and the npm package, and one from the commit deployed to the browser, the file the site serves and the value its page checks', () => {
    const manifest = JSON.parse(git('show', `${TAG}:wasm/pkg/manifest.json`).toString());
    const wasm = manifest.artifacts.find((a) => a.file === 'bmk_wasm_bg.wasm').sha256;
    assert.equal(sha256(git('show', `${TAG}:wasm/pkg/bmk_wasm_bg.wasm`)), wasm, 'the tag holds the module its manifest names');
    const rebuild = record('wasm-rebuild.json');
    assert.equal(rebuild.commit, TAG_COMMIT);
    assert.equal(rebuild.status, 0, 'node wasm/build.mjs --check in a clean clone of the tag');
    assert.equal(rebuild.last_line, 'Reproduced: every artifact matches the manifest byte for byte.');
    assert.deepEqual(rebuild.manifest, manifest.artifacts);
    assert.equal(record('npm.json').files['pkg/bmk_wasm_bg.wasm'], wasm, 'npm');
    const site = record('site.json');
    const deployed = JSON.parse(git('show', `${site.built_from}:wasm/pkg/manifest.json`).toString()).artifacts.find((a) => a.file === 'bmk_wasm_bg.wasm').sha256;
    // The site deploys only once main's CI is green past the tag: until then its record is of the release before.
    const holds = (tag) => spawnSync('git', ['-C', ROOT, 'merge-base', '--is-ancestor', tag, site.built_from]).status === 0;
    const of = siteRecordHeld(RELEASE, releaseTags(), holds);
    assert.ok(of !== null, `the site record is of ${RELEASE} or of the release before, not older`);
    if (record('npm.json').version === RELEASE.slice(1) && of === 'release') assert.equal(deployed, wasm, 'npm carries the release: one module');
    assert.equal(site.served['pkg/bmk_wasm_bg.wasm'], deployed, 'the site');
    // The page runs the module only if its bytes have the SHA-256 written in the page (web/app.js).
    const built = builtSite();
    const page = readFileSync(join(built, 'index.html'), 'utf8');
    assert.ok(page.includes(deployed), 'the page pins the module by this SHA-256');
    assert.equal(site.served['index.html'], sha256(page), 'and the page served is that page');
});

/** A checkout of `commit` in a folder of its own (git worktree), made once, removed when the tests end:
 * what is published is held against the commit it was made from, whatever main has become since. */
const trees = new Map();
function treeAt(commit) {
    if (!trees.has(commit)) {
        // Its real path: on macOS the temporary folder is behind a link (/var is /private/var), and a
        // script that runs only when it is the program run compares the two.
        const dir = realpathSync(mkdtempSync(join(tmpdir(), 'audit3-tree-')));
        git('worktree', 'add', '--detach', '--quiet', dir, commit);
        trees.set(commit, dir);
    }
    return trees.get(commit);
}
after(() => {
    for (const dir of trees.values()) git('worktree', 'remove', '--force', dir);
});
let siteDir = null;
/** The site web/build.mjs writes from the commit the record says was deployed (web/dist of its checkout). */
function builtSite() {
    if (!siteDir) {
        const tree = treeAt(record('site.json').built_from);
        execFileSync('node', [join(tree, 'web', 'build.mjs')], { cwd: tree, stdio: 'ignore' });
        siteDir = join(tree, 'web', 'dist');
    }
    return siteDir;
}
function walk(dir, prefix = '') {
    const out = {};
    for (const name of readdirSync(dir).sort()) {
        const path = join(dir, name);
        if (statSync(path).isDirectory()) Object.assign(out, walk(path, `${prefix}${name}/`));
        else out[`${prefix}${name}`] = sha256(readFileSync(path));
    }
    return out;
}

test('INVERSE: every file btcmigrationkit.com serves is the one web/build.mjs writes from the commit deployed, manifest included, and nothing the build writes is missing online', () => {
    const site = record('site.json');
    assert.equal(site.deployed_commit, site.built_from, 'the record compares the commit GitHub Pages deployed');
    assert.equal(git('merge-base', site.built_from, 'HEAD').toString().trim(), site.built_from, 'a commit of main');
    const local = walk(builtSite());
    const manifest = JSON.parse(readFileSync(join(builtSite(), 'manifest.json'), 'utf8'));
    assert.ok(manifest.files.length > 200 && Object.keys(local).length === manifest.files.length + 1, `${Object.keys(local).length} files`);
    assert.deepEqual(site.served, local);
    for (const file of manifest.files) assert.equal(site.served[file.path], file.sha256, `${file.path}: the published manifest`);
});

test('INVERSE: the repository GitBook reads (btcmigrationkit/docs) is the tree scripts/publish-docs.mjs writes from docs/ of the commit it was published from, file by file, and docs.btcmigrationkit.com serves each of its pages', () => {
    const docs = record('docs.json');
    assert.equal(git('merge-base', docs.from, 'HEAD').toString().trim(), docs.from, 'a commit of main');
    const out = mkdtempSync(join(tmpdir(), 'audit3-docs-'));
    let pages;
    try {
        const tree = treeAt(docs.from);
        execFileSync('node', [join(tree, 'scripts', 'publish-docs.mjs'), '--out', out], { cwd: tree, stdio: 'ignore' });
        const written = walk(out);
        assert.deepEqual(docs.files, written);
        pages = Object.keys(written).filter((p) => /^(guide|command-line|developers)\/.+\.md$/.test(p) && !p.endsWith('/SUMMARY.md')).sort();
    } finally {
        rmSync(out, { recursive: true, force: true });
    }
    // The rendering: each page asked as GitBook's Markdown; `held` counts the page's paragraphs found
    // in it by their first 60 characters (tables and code are rendered otherwise, hence the half).
    const online = record('docs-online.json');
    assert.deepEqual(Object.keys(online).sort(), pages, 'every page of the tree asked online');
    for (const [page, seen] of Object.entries(online)) {
        assert.equal(seen.status, 200, page);
        assert.ok(seen.held * 2 >= seen.paragraphs, `${page}: ${seen.held} of ${seen.paragraphs} paragraphs online`);
    }
    // A page written for this publication is online whole: the synchronisation reached the head.
    assert.equal(online['guide/migrate-a-wallet.md'].held, online['guide/migrate-a-wallet.md'].paragraphs);
});

test('PASSING: the release last published holds the eight files of the convention under the SHA-256 that SHA256SUMS lists, attached by the workflow, and its text is the notes of the tag', () => {
    const release = record('release.json');
    const version = JSON.parse(readFileSync(join(ROOT, 'wasm', 'package.json'), 'utf8')).version;
    assert.equal(release.tag, releaseHeld(version, releaseTags(), tagsAtHead()), 'the repository\'s version past its tag, else the release tagged before');
    assert.equal(release.draft, false);
    assert.equal(release.author, 'github-actions[bot]');
    const sums = release.signed.SHA256SUMS.trimEnd().split('\n').map((line) => line.split('  '));
    assert.equal(sums.length, 8);
    for (const [digest, name] of sums) {
        const asset = release.assets.find((a) => a.name === name);
        assert.equal(release.downloaded_sha256[name], digest, `${name}: the file downloaded`);
        assert.equal(asset.digest, `sha256:${digest}`, `${name}: the digest GitHub states`);
        assert.equal(asset.uploader, 'github-actions[bot]', `${name}: attached by the workflow`);
    }
    assert.equal(release.downloaded_sha256.SHA256SUMS, sha256(release.signed.SHA256SUMS));
    assert.deepEqual(release.assets.map((a) => a.name).filter((n) => !sums.some(([, name]) => name === n)).sort(), ['SHA256SUMS', 'SHA256SUMS.minisig', 'SHA256SUMS.minisig2']);
    // scripts/release-body.mjs on the notes of the tag (GitHub keeps the text with CRLF line ends).
    const notes = git('show', `${RELEASE}:docs/release-notes-${V}.md`);
    const expected = spawnSync('node', [join(ROOT, 'scripts', 'release-body.mjs'), `docs/release-notes-${V}.md`, RELEASE], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(sha256(readFileSync(join(ROOT, 'docs', `release-notes-${V}.md`))), sha256(notes), 'the notes have not changed since the tag');
    assert.equal(release.body.replaceAll('\r\n', '\n').trimEnd(), expected.stdout.trimEnd());
});

test('PASSING: GitHub attests each of the nine files of the release for the release workflow run by the push of its tag, at the tag\'s commit, on a GitHub-hosted runner', () => {
    const release = record('release.json');
    const names = Object.keys(release.downloaded_sha256);
    assert.equal(names.length, 9);
    const workflow = `https://github.com/btcmigrationkit/btc-migration-kit/.github/workflows/release.yml@refs/tags/${RELEASE}`;
    for (const name of names) {
        const [attestation, ...others] = release.attestations[name];
        assert.deepEqual(others, [], `${name}: one attestation`);
        assert.equal(attestation.predicateType, 'https://slsa.dev/provenance/v1');
        assert.equal(attestation.subjects[name], release.downloaded_sha256[name], `${name}: the digest attested`);
        assert.deepEqual(attestation.workflow, { path: '.github/workflows/release.yml', ref: `refs/tags/${RELEASE}`, repository: 'https://github.com/btcmigrationkit/btc-migration-kit' });
        const c = attestation.certificate;
        assert.equal(c.subjectAlternativeName, workflow);
        assert.equal(c.buildSignerURI, workflow);
        assert.equal(c.sourceRepositoryRef, `refs/tags/${RELEASE}`);
        assert.equal(c.sourceRepositoryDigest, RELEASE_COMMIT);
        assert.equal(c.githubWorkflowSHA, RELEASE_COMMIT);
        assert.equal(c.buildTrigger, 'push');
        assert.equal(c.runnerEnvironment, 'github-hosted');
        assert.equal(attestation.resolvedDependencies[0].digest.gitCommit, RELEASE_COMMIT);
    }
    assert.equal(git('merge-base', RELEASE, 'HEAD').toString().trim(), RELEASE_COMMIT, 'the tag is in the history of this branch');
});

/**
 * A minisign signature held to a minisign public key with node's own Ed25519 (no tool needed):
 * the signature of the file (of its BLAKE2b-512 when the algorithm is "ED"), then the global
 * signature of that signature and the trusted comment. Returns the trusted comment, or throws.
 */
function minisignVerify(message, signatureText, publicKeyText) {
    const key = Buffer.from(publicKeyText.trim().split('\n')[1], 'base64');
    const lines = signatureText.trim().split('\n');
    const signature = Buffer.from(lines[1], 'base64');
    const comment = lines[2].replace(/^trusted comment: /, '');
    const global = Buffer.from(lines[3], 'base64');
    assert.equal(key.subarray(0, 2).toString(), 'Ed', 'an Ed25519 minisign key');
    assert.deepEqual(signature.subarray(2, 10), key.subarray(2, 10), 'the signature names the key');
    const algorithm = signature.subarray(0, 2).toString();
    assert.ok(['Ed', 'ED'].includes(algorithm), algorithm);
    const publicKey = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), key.subarray(10)]), format: 'der', type: 'spki' });
    const signed = algorithm === 'ED' ? createHash('blake2b512').update(message).digest() : message;
    assert.ok(verify(null, signed, publicKey, signature.subarray(10)), 'the signature of the file');
    assert.ok(verify(null, Buffer.concat([signature.subarray(10), Buffer.from(comment)]), publicKey, global), 'the signature of the trusted comment');
    return comment;
}

test('PASSING: both signatures attached to the release verify on its SHA256SUMS with the maintainer\'s two public keys, and their trusted comment names its version', (t) => {
    const { signed } = record('release.json');
    // The two public keys as recorded on 2026-12-13 (the same bytes as keys/minisign.pub and
    // keys/minisign2.pub, committed since).
    const key = readFileSync(join(DATA, 'keys', 'minisign.pub'), 'utf8');
    assert.equal(key, readFileSync(join(ROOT, 'keys', 'minisign.pub'), 'utf8'));
    assert.equal(minisignVerify(Buffer.from(signed.SHA256SUMS), signed['SHA256SUMS.minisig'], key), `btc-migration-kit ${V} SHA256SUMS, signed by the maintainer`);
    // The SLH-DSA signature needs minisign 2.0 or later: checked when that tool is on this machine.
    const version = spawnSync('minisign', ['-v'], { encoding: 'utf8' });
    const major = Number((`${version.stdout}${version.stderr}`.match(/minisign (\d+)\./) ?? [])[1]);
    if (!(major >= 2)) return t.diagnostic('minisign 2.0 or later is not on this machine: SHA256SUMS.minisig2 (SLH-DSA) not checked here');
    const dir = mkdtempSync(join(tmpdir(), 'audit3-sig-'));
    try {
        for (const [name, text] of Object.entries(signed)) writeFileSync(join(dir, name), text);
        for (const [signature, publicKey] of [['SHA256SUMS.minisig', 'minisign.pub'], ['SHA256SUMS.minisig2', 'minisign2.pub']]) {
            const r = spawnSync('minisign', ['-Vm', join(dir, 'SHA256SUMS'), '-x', join(dir, signature), '-p', join(DATA, 'keys', publicKey)], { encoding: 'utf8' });
            assert.equal(r.status, 0, `${signature}: ${r.stdout}${r.stderr}`);
            assert.ok(r.stdout.includes(`Trusted comment: btc-migration-kit ${V} SHA256SUMS, signed by the maintainer`), r.stdout);
        }
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('BREAKING: sums with one digit changed, a trusted comment naming another version, or the other key: each fails the same verification', () => {
    const { signed } = record('release.json');
    const key = readFileSync(join(DATA, 'keys', 'minisign.pub'), 'utf8');
    const sums = signed.SHA256SUMS;
    const altered = sums.replace(/^./, (c) => (c === '0' ? '1' : '0'));
    assert.notEqual(altered, sums);
    assert.throws(() => minisignVerify(Buffer.from(altered), signed['SHA256SUMS.minisig'], key), /the signature of the file/);
    const renamed = signed['SHA256SUMS.minisig'].replace(`kit ${V} `, 'kit 9.9.9 ');
    assert.notEqual(renamed, signed['SHA256SUMS.minisig']);
    assert.throws(() => minisignVerify(Buffer.from(sums), renamed, key), /the signature of the trusted comment/);
    const other = createHash('sha256').update('another key').digest();
    const forged = `untrusted comment: x\n${Buffer.concat([Buffer.from(key.trim().split('\n')[1], 'base64').subarray(0, 10), other]).toString('base64')}\n`;
    assert.throws(() => minisignVerify(Buffer.from(sums), signed['SHA256SUMS.minisig'], forged), /the signature of the file/);
});
