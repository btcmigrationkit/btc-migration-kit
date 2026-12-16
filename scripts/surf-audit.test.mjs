// External audit of the outer surfaces and the supply chain, 2026-12-16 (component SURF): the checks
// of its findings that read the repository's own texts and workflows (node --test
// scripts/surf-audit.test.mjs, run by scripts/ci.sh in its step `repo`). Each block names its finding.
//
//   BMK-SURF-02  the install guide checks the maintainer's signature of SHA256SUMS, as the README does;
//   BMK-SURF-03  every test file of the repository is run by scripts/ci.sh;
//   BMK-SURF-04  no workflow reads a package cache another run could have written;
//   BMK-SURF-05  a workflow's run block expands only values the workflow itself sets;
//   BMK-SURF-06  one release run per tag at a time.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { MINISIGN_COMMAND, SIGNATURES, SUMS } from '../web/download.mjs';
import { ROOT } from './repo-checks.mjs';
import { parseYaml } from './release-signing.mjs';
import { trustedComment } from './sign-sums.mjs';

const read = (path) => readFileSync(join(ROOT, path), 'utf8');

const INSTALL_GUIDE = read('docs/guide/install.md');
const README = read('README.md');
const KIT_VERSION = /^version = "(\d+\.\d+\.\d+)"$/m.exec(read('Cargo.toml'))[1];

/** The identifier minisign gives a public key, from the key file's untrusted comment. */
function keyIdentifier(publicKeyPath) {
    const comment = read(publicKeyPath).split('\n')[0];
    const identifier = /public key ([0-9A-F]{16})$/.exec(comment);
    assert.ok(identifier, `${publicKeyPath}: no key identifier in "${comment}"`);
    return identifier[1];
}

const ED25519_COMMAND = MINISIGN_COMMAND;
const SLH_DSA_COMMAND = `minisign -Vm ${SUMS} -x ${SIGNATURES[1]} -p minisign2.pub`;

// ---- BMK-SURF-02: the install guide and the maintainer's signature.

test('PASSING: the install guide checks SHA256SUMS against both of the maintainer\'s keys', () => {
    assert.ok(INSTALL_GUIDE.includes(ED25519_COMMAND), 'the Ed25519 signature is checked');
    assert.ok(INSTALL_GUIDE.includes(SLH_DSA_COMMAND), 'the SLH-DSA signature is checked');
    assert.ok(INSTALL_GUIDE.includes(SIGNATURES[0]) && INSTALL_GUIDE.includes(SIGNATURES[1]));
});

test('BREAKING: the install guide no longer says the release is unsigned or that its signature is to come', () => {
    for (const stale of ['**not signed yet**', 'is not there yet']) {
        assert.ok(!INSTALL_GUIDE.includes(stale), `the guide still says "${stale}"`);
    }
});

test('NEUTRAL: the install guide still checks each file\'s SHA-256 against SHA256SUMS, on every system', () => {
    for (const command of ['shasum -a 256 -c SHA256SUMS --ignore-missing', 'sha256sum -c SHA256SUMS --ignore-missing', 'Get-FileHash']) {
        assert.ok(INSTALL_GUIDE.includes(command), command);
    }
});

test('INVERSE: the key identifiers the guide names are those of the key files the repository publishes', () => {
    for (const keyFile of ['keys/minisign.pub', 'keys/minisign2.pub']) {
        const identifier = keyIdentifier(keyFile);
        assert.ok(INSTALL_GUIDE.includes(identifier), `${keyFile} (${identifier})`);
        assert.ok(README.includes(identifier), `README: ${keyFile} (${identifier})`);
    }
});

test('DERIVED: the guide, the README and the download page give the same commands, and the trusted comment of this version', () => {
    for (const command of [ED25519_COMMAND, SLH_DSA_COMMAND]) assert.ok(README.includes(command), `README: ${command}`);
    assert.ok(INSTALL_GUIDE.includes(trustedComment(KIT_VERSION)), trustedComment(KIT_VERSION));
    const signatureCheck = INSTALL_GUIDE.indexOf(ED25519_COMMAND);
    const firstLaunch = INSTALL_GUIDE.indexOf('## 3. First launch');
    assert.ok(signatureCheck > 0 && signatureCheck < firstLaunch, 'the signature is checked before the first launch');
});

// ---- BMK-SURF-03: every test file is run.

/** The test files git knows, outside the proofs of concept (pocs/, each run by its own README). */
function trackedTestFiles() {
    const listed = execFileSync('git', ['ls-files', '*.test.mjs', '*.test.js'], { cwd: ROOT, encoding: 'utf8' });
    return listed.split('\n').filter((path) => path !== '' && !path.startsWith('pocs/'));
}

const CI_SCRIPT = read('scripts/ci.sh');

test('PASSING: the completeness audit of the window and this file are run by scripts/ci.sh', () => {
    for (const file of ['scripts/audit-gaps.test.mjs', 'scripts/surf-audit.test.mjs']) {
        assert.match(CI_SCRIPT, new RegExp(`node --test [^\\n]*${file.replaceAll('.', '\\.')}`), file);
    }
});

test('BREAKING: a test file the script does not name is found', () => {
    const notRun = (script) => trackedTestFiles().filter((file) => !script.includes(file));
    const withoutGaps = CI_SCRIPT.replaceAll('scripts/audit-gaps.test.mjs', '');
    assert.deepEqual(notRun(withoutGaps), ['scripts/audit-gaps.test.mjs']);
});

test('NEUTRAL: the test files outside the proofs of concept are still found where they were', () => {
    const files = trackedTestFiles();
    for (const folder of ['web/', 'desktop/dev/', 'scripts/', 'wasm/', 'vectors/']) {
        assert.ok(files.some((file) => file.startsWith(folder)), folder);
    }
});

test('INVERSE: every test file scripts/ci.sh names exists', () => {
    const named = [...CI_SCRIPT.matchAll(/[\w./-]+\.test\.mjs/g)].map((match) => match[0]);
    const tracked = new Set(trackedTestFiles());
    for (const file of named) assert.ok(tracked.has(file), `scripts/ci.sh names ${file}, which git does not know`);
});

test('DERIVED: every test file of the repository is run by scripts/ci.sh', () => {
    assert.deepEqual(trackedTestFiles().filter((file) => !CI_SCRIPT.includes(file)), []);
});

// ---- BMK-SURF-04, BMK-SURF-05, BMK-SURF-06: the workflows.

const WORKFLOW_DIR = '.github/workflows';
const WORKFLOWS = readdirSync(join(ROOT, WORKFLOW_DIR))
    .filter((name) => name.endsWith('.yml'))
    .map((name) => ({ name, text: read(`${WORKFLOW_DIR}/${name}`) }))
    .map((workflow) => ({ ...workflow, doc: parseYaml(workflow.text) }));

/** Every step of every job of a workflow document, with its job's name. */
function stepsOf(doc) {
    return Object.entries(doc.jobs).flatMap(([job, body]) => (body.steps ?? []).map((step) => ({ job, step })));
}

/** The steps of `doc` that set up Node and do not switch its package cache off. */
function cachedNodeSetups(doc) {
    return stepsOf(doc)
        .filter(({ step }) => String(step.uses ?? '').startsWith('actions/setup-node@'))
        .filter(({ step }) => String(step.with?.['package-manager-cache']) !== 'false')
        .map(({ job }) => job);
}

test('PASSING: every Node set up by a workflow reads no package cache', () => {
    for (const { name, doc } of WORKFLOWS) assert.deepEqual(cachedNodeSetups(doc), [], name);
});

test('BREAKING: a setup of Node with its cache left on is found, its job named', () => {
    const release = WORKFLOWS.find((workflow) => workflow.name === 'release.yml');
    const cacheOn = release.text.replace('package-manager-cache: false', 'package-manager-cache: true');
    assert.deepEqual(cachedNodeSetups(parseYaml(cacheOn)), ['release']);
    const cacheUnsaid = release.text.replace(/\n +# No cache[^\n]*\n +package-manager-cache: false/, '');
    assert.deepEqual(cachedNodeSetups(parseYaml(cacheUnsaid)), ['release']);
});

/**
 * The contexts a run block may expand: values the workflow itself sets (its matrix, its own env,
 * the release job's version, which that job checks is digits and dots). Anything else (an event's
 * text, an input, a branch name) reaches the shell as code.
 */
const TRUSTED_EXPANSIONS = [/^matrix\.[a-z_]+$/, /^env\.[A-Z_]+$/, /^needs\.release\.outputs\.version$/];

/** The expressions a workflow's run blocks expand that are not of a trusted context. */
function untrustedExpansions(doc) {
    const found = [];
    for (const { job, step } of stepsOf(doc)) {
        for (const match of String(step.run ?? '').matchAll(/\$\{\{\s*(.*?)\s*\}\}/g)) {
            const expression = match[1];
            if (!TRUSTED_EXPANSIONS.some((trusted) => trusted.test(expression))) found.push(`${job}: ${expression}`);
        }
    }
    return found;
}

test('NEUTRAL: every expression a run block expands is of a value the workflow sets', () => {
    for (const { name, doc } of WORKFLOWS) assert.deepEqual(untrustedExpansions(doc), [], name);
});

test('INVERSE: an event\'s text or an input expanded in a run block is found', () => {
    const release = WORKFLOWS.find((workflow) => workflow.name === 'release.yml');
    const withInput = release.text.replace('run: tar -cf "$BMK_NAME.tar"', 'run: echo ${{ github.event.inputs.tag }}; tar -cf "$BMK_NAME.tar"');
    assert.deepEqual(untrustedExpansions(parseYaml(withInput)), ['cli-build: github.event.inputs.tag']);
    const ci = WORKFLOWS.find((workflow) => workflow.name === 'ci.yml');
    const withHeadRef = ci.text.replace('run: scripts/ci.sh web', 'run: scripts/ci.sh web ${{ github.head_ref }}');
    assert.deepEqual(untrustedExpansions(parseYaml(withHeadRef)), ['web: github.head_ref']);
});

test('DERIVED: the release workflow runs once per tag at a time, a second run waiting rather than cancelling', () => {
    const release = WORKFLOWS.find((workflow) => workflow.name === 'release.yml').doc;
    assert.equal(release.concurrency.group, `release-${release.env.TAG}`);
    assert.equal(release.concurrency['cancel-in-progress'], 'false');
    const pages = WORKFLOWS.find((workflow) => workflow.name === 'pages.yml').doc;
    assert.equal(pages.concurrency['cancel-in-progress'], 'false', 'the site keeps its own rule');
});
