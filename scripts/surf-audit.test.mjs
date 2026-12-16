// External audit of the outer surfaces and the supply chain, 2026-12-16 (component SURF): the checks
// of its findings that read the repository's own texts and workflows (node --test
// scripts/surf-audit.test.mjs, run by scripts/ci.sh in its step `repo`). Each block names its finding.
//
//   BMK-SURF-02  the install guide checks the maintainer's signature of SHA256SUMS, as the README does;
//   BMK-SURF-03  every test file of the repository is run by scripts/ci.sh;
//   BMK-SURF-04  no workflow reads a package cache another run could have written;
//   BMK-SURF-05  a workflow's run block expands no expression: the matrix and the version reach it as variables;
//   BMK-SURF-06  one release run per tag at a time;
//   BMK-SURF-09  cargo-deny reports every unmaintained or unsound crate of each graph;
//   BMK-SURF-12  the security policy counts every program and surface the release ships;
//   BMK-SURF-13  every source line of the command line, the module and the window fits rustfmt's width;
//   BMK-SURF-17  every npm module a workflow installs comes from a committed lock file;
//   BMK-SURF-18  no binding of the surfaces' sources is named by one letter.

import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { MINISIGN_COMMAND, SIGNATURES, SUMS } from '../web/download.mjs';
import { MIN_ADVISORY_REASON_CHARS, ROOT, WINDOW_ACCEPTED_ADVISORIES, advisoriesTable, ignoredAdvisories, lockedVersions } from './repo-checks.mjs';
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

/** A `${{ ... }}` expression in a text, its inside captured. */
const TEMPLATE_EXPRESSION = /\$\{\{\s*(.*?)\s*\}\}/g;

/** Every expression a workflow's run blocks expand, as `job: expression`. */
function runBlockExpansions(doc) {
    const found = [];
    for (const { job, step } of stepsOf(doc)) {
        for (const match of String(step.run ?? '').matchAll(TEMPLATE_EXPRESSION)) {
            found.push({ job, expression: match[1] });
        }
    }
    return found;
}

/** The expressions a workflow's run blocks expand that are not of a trusted context. */
function untrustedExpansions(doc) {
    const untrusted = runBlockExpansions(doc).filter(({ expression }) => !TRUSTED_EXPANSIONS.some((trusted) => trusted.test(expression)));
    return untrusted.map(({ job, expression }) => `${job}: ${expression}`);
}

/**
 * The variables through which the matrix and the release's version reach the scripts (BMK-SURF-05):
 * MATRIX_<FIELD> holds `matrix.<field>`, KIT_VERSION the version the job release checks.
 */
const SCRIPT_VARIABLE = /\$\{?(MATRIX_[A-Z]+|KIT_VERSION)\}?|\$env:(MATRIX_[A-Z]+|KIT_VERSION)\b/g;

/** The expression a script variable of SCRIPT_VARIABLE must be set to in its job's env. */
function expectedSource(variableName) {
    if (variableName === 'KIT_VERSION') {
        return '${{ needs.release.outputs.version }}';
    }
    const matrixField = variableName.slice('MATRIX_'.length).toLowerCase();
    return `\${{ matrix.${matrixField} }}`;
}

/** The script variables of a workflow's run blocks that their job's env does not set from their source, as `job: NAME`. */
function variablesNotFromTheirSource(doc) {
    const found = [];
    for (const [job, body] of Object.entries(doc.jobs)) {
        for (const step of body.steps ?? []) {
            for (const match of String(step.run ?? '').matchAll(SCRIPT_VARIABLE)) {
                const variableName = match[1] ?? match[2];
                if (body.env?.[variableName] !== expectedSource(variableName)) {
                    found.push(`${job}: ${variableName}`);
                }
            }
        }
    }
    return [...new Set(found)];
}

test('PASSING: every matrix value and the version a run block reads reach it through its job\'s env, set from their source', () => {
    for (const { name, doc } of WORKFLOWS) {
        assert.deepEqual(variablesNotFromTheirSource(doc), [], name);
    }
    const release = WORKFLOWS.find((workflow) => workflow.name === 'release.yml').doc;
    const scriptsOfWindow = stepsOf(release).filter(({ job }) => job === 'window').map(({ step }) => String(step.run ?? '')).join('\n');
    assert.match(scriptsOfWindow, /\$\(\$env:KIT_VERSION\)/, 'the PowerShell steps read the version from the env too');
});

test('BREAKING: a run block that expands an expression, or reads a matrix variable its job does not set, is found, its job named', () => {
    const release = WORKFLOWS.find((workflow) => workflow.name === 'release.yml');
    const expanded = release.text.replace('gh release upload "$TAG" "$BMK_NAME.${MATRIX_ARCHIVE}"', 'gh release upload "$TAG" "$BMK_NAME.${{ matrix.archive }}"');
    assert.notEqual(expanded, release.text);
    assert.deepEqual(runBlockExpansions(parseYaml(expanded)), [{ job: 'cli', expression: 'matrix.archive' }]);
    const unset = release.text.replace('      MATRIX_ARCHIVE: ${{ matrix.archive }}\n      # Whether the Apple steps run', '      # Whether the Apple steps run');
    assert.notEqual(unset, release.text);
    assert.deepEqual(variablesNotFromTheirSource(parseYaml(unset)), ['cli: MATRIX_ARCHIVE']);
});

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

test('DERIVED: no run block of any workflow expands an expression', () => {
    for (const { name, doc } of WORKFLOWS) {
        assert.deepEqual(runBlockExpansions(doc), [], name);
    }
});

test('DERIVED: the release workflow runs once per tag at a time, a second run waiting rather than cancelling', () => {
    const release = WORKFLOWS.find((workflow) => workflow.name === 'release.yml').doc;
    assert.equal(release.concurrency.group, `release-${release.env.TAG}`);
    assert.equal(release.concurrency['cancel-in-progress'], 'false');
    const pages = WORKFLOWS.find((workflow) => workflow.name === 'pages.yml').doc;
    assert.equal(pages.concurrency['cancel-in-progress'], 'false', 'the site keeps its own rule');
});

// ---- BMK-SURF-09: cargo-deny reports every unmaintained or unsound crate of each graph.

const KIT_DENY = read('deny.toml');
const WINDOW_DENY = read('desktop/src-tauri/deny.toml');
const WINDOW_LOCK = read('desktop/src-tauri/Cargo.lock');

test('PASSING: both graphs fail on any unmaintained or unsound crate, not only on a direct dependency', () => {
    for (const [name, denyToml] of [['deny.toml', KIT_DENY], ['desktop/src-tauri/deny.toml', WINDOW_DENY]]) {
        const table = advisoriesTable(denyToml);
        assert.match(table, /^unmaintained = "all"$/m, name);
        assert.match(table, /^unsound = "all"$/m, name);
    }
});

test('BREAKING: an advisory accepted without a reason is found', () => {
    const withoutReason = WINDOW_DENY.replace(/(\{ id = "RUSTSEC-2024-0370"), reason = "[^"]*"/, '$1');
    const unexplained = ignoredAdvisories(withoutReason).filter((advisory) => advisory.reason.length < MIN_ADVISORY_REASON_CHARS);
    assert.deepEqual(unexplained.map((advisory) => advisory.id), ['RUSTSEC-2024-0370']);
});

test('NEUTRAL: a yanked crate still fails both graphs, and the kit\'s own graph accepts no advisory', () => {
    for (const denyToml of [KIT_DENY, WINDOW_DENY]) assert.match(advisoriesTable(denyToml), /^yanked = "deny"$/m);
    assert.deepEqual(ignoredAdvisories(KIT_DENY), []);
});

test('INVERSE: each advisory the window accepts is of a crate its lock holds, and says why', () => {
    const accepted = ignoredAdvisories(WINDOW_DENY);
    assert.deepEqual(accepted.map((advisory) => advisory.id), Object.keys(WINDOW_ACCEPTED_ADVISORIES));
    for (const advisory of accepted) {
        assert.ok(advisory.reason.length >= MIN_ADVISORY_REASON_CHARS, `${advisory.id}: a reason`);
    }
    assert.deepEqual(lockedVersions(WINDOW_LOCK, 'proc-macro-error'), ['1.0.4']);
});

test('DERIVED: the glib version the reason names is the one the window\'s lock holds', () => {
    const glib = ignoredAdvisories(WINDOW_DENY).find((advisory) => advisory.id === 'RUSTSEC-2024-0429');
    const versions = lockedVersions(WINDOW_LOCK, 'glib');
    assert.equal(versions.length, 1, versions.join(' '));
    assert.ok(glib.reason.includes(`glib ${versions[0].split('.').slice(0, 2).join('.')}`), `${glib.reason} / ${versions[0]}`);
});

// ---- BMK-SURF-12: the security policy counts every program and surface the release ships.

const SECURITY = read('SECURITY.md');
const WHAT_COUNTS = SECURITY.slice(SECURITY.indexOf('## What counts'), SECURITY.indexOf('## What does not'));
/** What a release ships, as PRIVACY.md lists it, and the words SECURITY.md names each by. */
const SHIPPED = { 'bmk scan': '`bmk scan`', 'bmk-facts': '`bmk-facts`', 'bmk-api': '`bmk-api`', 'bmk-custody': '`bmk-custody`', window: 'the window', module: 'the WebAssembly module', page: 'address-check page' };

test('PASSING: what counts as a vulnerability names each program and surface the release ships', () => {
    for (const [surface, words] of Object.entries(SHIPPED)) assert.ok(WHAT_COUNTS.includes(words), `${surface}: ${words}`);
});

test('BREAKING: a policy that leaves the window, the local API and the custodian mode out is found', () => {
    const before = execFileSync('git', ['show', 'a76ab6f:SECURITY.md'], { cwd: ROOT, encoding: 'utf8' });
    const counted = before.slice(before.indexOf('## What counts'), before.indexOf('## What does not'));
    const missing = Object.entries(SHIPPED).filter(([, words]) => !counted.includes(words)).map(([surface]) => surface);
    assert.deepEqual(missing, ['bmk-api', 'bmk-custody', 'window', 'page']);
});

test('NEUTRAL: the reporting channel and the rule on secrets in a report are unchanged', () => {
    assert.match(SECURITY, /\*\*Report a vulnerability\*\*/);
    assert.match(SECURITY, /never send a private key, an extended private key or a recovery phrase/);
});

test('INVERSE: every surface SECURITY.md counts is one PRIVACY.md describes', () => {
    const privacy = read('PRIVACY.md');
    for (const words of ['`bmk-facts`', '`bmk-api`', '`bmk-custody`', 'The window', 'The WebAssembly module', 'address-check page']) {
        assert.ok(privacy.includes(words), words);
    }
});

test('DERIVED: what does not count still sends a disagreement with BIP 362 to its own discussion', () => {
    assert.ok(SECURITY.indexOf('## What does not') > SECURITY.indexOf('## What counts'));
    assert.match(SECURITY, /Disagreement with BIP 362 itself/);
});

// ---- BMK-SURF-17: every npm module a workflow installs comes from a committed lock file.

/** The files git tracks. */
const TRACKED_FILES = new Set(execFileSync('git', ['ls-files'], { cwd: ROOT, encoding: 'utf8' }).split('\n'));

/** The folder of the browser tests' modules, and the exact versions the desktop workflow installed before its lock. */
const BROWSER_MODULES = 'desktop/dev/browser-modules';
const BROWSER_MODULE_VERSIONS = { '@ngraveio/bc-ur': '1.1.13', 'playwright-core': '1.64.1' };

/** The registry every module of a lock must come from. */
const NPM_REGISTRY = 'https://registry.npmjs.org/';

/** The folder an `npm ci` line installs into: its `--prefix`, else the repository's root. */
function npmCiFolder(line) {
    const prefix = /--prefix\s+("?)([^\s"]+)\1/.exec(line);
    if (prefix === null) {
        return '.';
    }
    return prefix[2];
}

/** What is wrong with one npm line of a run block: an install from no lock, a lock git does not track, an install script let run. */
function npmLineFindings(line, tracked) {
    if (/\bnpm (install|i|add|update)\b/.test(line)) {
        return ['npm install, with no lock file'];
    }
    if (!/\bnpm ci\b/.test(line)) {
        return [];
    }
    const found = [];
    const lockFile = `${npmCiFolder(line)}/package-lock.json`.replace(/^\.\//, '');
    if (!tracked.has(lockFile)) {
        found.push(`npm ci of ${lockFile}, which git does not track`);
    }
    if (!line.includes('--ignore-scripts')) {
        found.push('npm ci that runs install scripts');
    }
    return found;
}

/** The npm installs of a workflow's run blocks that are not an `npm ci --ignore-scripts` of a committed lock file, each with its job. */
function unlockedNpmInstalls(doc, tracked = TRACKED_FILES) {
    const found = [];
    for (const { job, step } of stepsOf(doc)) {
        for (const line of String(step.run ?? '').split('\n')) {
            for (const finding of npmLineFindings(line, tracked)) {
                found.push(`${job}: ${finding}`);
            }
        }
    }
    return found;
}

const DESKTOP_WORKFLOW = WORKFLOWS.find((workflow) => workflow.name === 'desktop.yml');

test('PASSING: the desktop workflow installs the browser tests\' modules from their committed lock file, at the versions it pinned', () => {
    assert.ok(DESKTOP_WORKFLOW.text.includes(`npm ci --ignore-scripts --no-audit --no-fund --prefix ${BROWSER_MODULES}`));
    assert.ok(DESKTOP_WORKFLOW.text.includes(`AUDIT3_NODE_MODULES=$GITHUB_WORKSPACE/${BROWSER_MODULES}/node_modules`));
    assert.ok(TRACKED_FILES.has(`${BROWSER_MODULES}/package-lock.json`));
    const manifest = JSON.parse(read(`${BROWSER_MODULES}/package.json`));
    assert.deepEqual(manifest.dependencies, BROWSER_MODULE_VERSIONS);
});

test('BREAKING: the install the desktop workflow ran before, the two modules pinned and their dependencies not, is found, its job named', () => {
    const before = DESKTOP_WORKFLOW.text.replace(
        `npm ci --ignore-scripts --no-audit --no-fund --prefix ${BROWSER_MODULES}`,
        'npm install --prefix "$RUNNER_TEMP/audit3" --no-save --ignore-scripts playwright-core@1.64.1 @ngraveio/bc-ur@1.1.13',
    );
    assert.deepEqual(unlockedNpmInstalls(parseYaml(before)), ['desktop: npm install, with no lock file']);
});

test('NEUTRAL: the lock holds the same two versions, and every module of it comes from npm\'s registry with its integrity', () => {
    const lock = JSON.parse(read(`${BROWSER_MODULES}/package-lock.json`));
    for (const [name, version] of Object.entries(BROWSER_MODULE_VERSIONS)) {
        assert.equal(lock.packages[`node_modules/${name}`].version, version, name);
    }
    const modules = Object.entries(lock.packages).filter(([path]) => path !== '');
    assert.ok(modules.length > Object.keys(BROWSER_MODULE_VERSIONS).length, 'the dependencies of the two are locked too');
    for (const [path, entry] of modules) {
        assert.ok(entry.resolved.startsWith(NPM_REGISTRY), `${path}: ${entry.resolved}`);
        assert.match(entry.integrity, /^sha512-/, path);
    }
});

test('INVERSE: an npm ci of a lock git does not track, or one that runs install scripts, is found', () => {
    const untrackedLock = DESKTOP_WORKFLOW.text.replace(`--prefix ${BROWSER_MODULES}`, '--prefix "$RUNNER_TEMP/audit3"');
    assert.deepEqual(unlockedNpmInstalls(parseYaml(untrackedLock)), ['desktop: npm ci of $RUNNER_TEMP/audit3/package-lock.json, which git does not track']);
    const withScripts = DESKTOP_WORKFLOW.text.replace('npm ci --ignore-scripts', 'npm ci');
    assert.deepEqual(unlockedNpmInstalls(parseYaml(withScripts)), ['desktop: npm ci that runs install scripts']);
});

test('DERIVED: every npm install of a workflow is an npm ci of a committed lock file', () => {
    for (const { name, doc } of WORKFLOWS) {
        assert.deepEqual(unlockedNpmInstalls(doc), [], name);
    }
});

// ---- BMK-SURF-13: every source line of the surfaces fits the formatter's width.

/** The folders of the surfaces' Rust sources: the command line, the module and the window. */
const SURFACE_SOURCE_FOLDERS = ['crates/bmk-cli/src', 'crates/bmk-wasm/src', 'desktop/src-tauri/src'];

/** The width rustfmt formats to (rustfmt.toml, max_width), in characters. */
const FORMATTER_WIDTH = Number(/^max_width = (\d+)$/m.exec(read('rustfmt.toml'))[1]);

/** The Rust files git tracks under `folder`. */
function trackedRustFiles(folder) {
    const listed = execFileSync('git', ['ls-files', `${folder}/*.rs`], { cwd: ROOT, encoding: 'utf8' });
    return listed.split('\n').filter((path) => path !== '');
}

/** The lines of `text` (a file named `name`) longer than `width` characters, as `name:line (length)`. */
function linesPastWidth(name, text, width) {
    const found = [];
    text.split('\n').forEach((line, index) => {
        // Counted in characters, not bytes or UTF-16 units: rustfmt counts a wide character once.
        const length = [...line].length;
        if (length > width) {
            found.push(`${name}:${index + 1} (${length})`);
        }
    });
    return found;
}

test('PASSING: every source line of the command line, the module and the window fits the formatter\'s width', () => {
    for (const folder of SURFACE_SOURCE_FOLDERS) {
        for (const file of trackedRustFiles(folder)) {
            assert.deepEqual(linesPastWidth(file, read(file), FORMATTER_WIDTH), [], file);
        }
    }
});

test('BREAKING: a line one character past the width is found', () => {
    const probe = `fn probe() {\n    let width = "${'w'.repeat(FORMATTER_WIDTH - 18)}";\n}\n`;
    assert.equal([...probe.split('\n')[1]].length, FORMATTER_WIDTH + 1);
    assert.deepEqual(linesPastWidth('probe.rs', probe, FORMATTER_WIDTH), [`probe.rs:2 (${FORMATTER_WIDTH + 1})`]);
});

test('NEUTRAL: the width is still rustfmt.toml\'s 120 columns', () => {
    assert.equal(FORMATTER_WIDTH, 120);
});

test('INVERSE: a line exactly at the width, or of wide characters counted once each, is kept', () => {
    const atWidth = 'x'.repeat(FORMATTER_WIDTH);
    const wideCharacters = '₿'.repeat(FORMATTER_WIDTH);
    assert.deepEqual(linesPastWidth('kept.rs', `${atWidth}\n${wideCharacters}\n`, FORMATTER_WIDTH), []);
});

test('DERIVED: each folder held is one of the surfaces\' sources and holds Rust files', () => {
    for (const folder of SURFACE_SOURCE_FOLDERS) {
        assert.ok(trackedRustFiles(folder).length > 0, folder);
    }
    assert.ok(trackedRustFiles('crates/bmk-wasm/src').includes('crates/bmk-wasm/src/lib.rs'));
});

// ---- BMK-SURF-18: no binding of the surfaces' sources is named by one letter.

/** The loop counters rule 3 lets keep one letter. */
const LOOP_COUNTERS = new Set(['i', 'j', 'k']);

/** Where a Rust binding is named: a let, a closure's or a function's parameter, a loop, a pattern. */
const BINDING_SITES = [
    /\blet\s+(?:mut\s+)?([a-z])\b/g,
    /\|\s*(?:&|mut\s+)?([a-z])\s*[:,|]/g,
    /,\s*(?:&|mut\s+)?([a-z])\s*\|/g,
    /\bfor\s+(?:&|mut\s+)?([a-z])\s+in\b/g,
    /[(,]\s*(?:&|mut\s+)?([a-z])\s*[:,)]/g,
];

/**
 * What in Rust is never a name, in the order a reader meets it: a line comment, a string or byte string
 * literal (its escapes and line continuations included, over several lines), a char or byte literal ('x', '\n', '\u{feff}', b'='). One
 * expression, so that the first to start wins: a `//` inside a string is the string's, a `"` inside a
 * comment is the comment's.
 */
const NOT_A_NAME = /\/\/[^\n]*|b?"(?:\\[\s\S]|[^"\\])*"|b?'(?:\\u\{[0-9a-fA-F]+\}|\\.|[^'\\])'/g;
/** A lifetime ('a): never a binding. */
const LIFETIME = /'[a-z_]\w*/g;

/** Rust source with its comments, strings, char literals and lifetimes blanked out, its lines kept. */
function codeOf(text) {
    const blanked = text.replace(NOT_A_NAME, (literal) => literal.replace(/[^\n]/g, ' '));
    return blanked.replace(LIFETIME, '');
}

/** The bindings of `text` (a file named `name`) named by one letter other than a loop counter, as `name:line: letter`. */
function oneLetterBindings(name, text) {
    const found = [];
    codeOf(text).split('\n').forEach((code, index) => {
        for (const site of BINDING_SITES) {
            for (const match of code.matchAll(site)) {
                const letter = match[1];
                if (!LOOP_COUNTERS.has(letter)) {
                    found.push(`${name}:${index + 1}: ${letter}`);
                }
            }
        }
    });
    return found;
}

/** The surfaces' Rust sources, as [path, text]. */
function surfaceSources() {
    return SURFACE_SOURCE_FOLDERS.flatMap((folder) => trackedRustFiles(folder)).map((file) => [file, read(file)]);
}

test('PASSING: the surfaces\' sources name each binding for what it is', () => {
    const sources = surfaceSources();
    assert.ok(sources.length >= 10, `${sources.length} files`);
    for (const [file, text] of sources) {
        assert.deepEqual(oneLetterBindings(file, text), [], file);
    }
});

test('BREAKING: a one-letter binding added to a source is found, by its line and letter', () => {
    const probe = 'fn probe(items: &[u8]) -> usize {\n    let t = items.len();\n    items.iter().filter(|x| **x > 0).count() + t\n}\n';
    assert.deepEqual(oneLetterBindings('probe.rs', probe), ['probe.rs:2: t', 'probe.rs:3: x']);
    const parameter = 'fn probe(e: &str, count: usize) -> bool {\n    e.len() == count\n}\n';
    assert.deepEqual(oneLetterBindings('probe.rs', parameter), ['probe.rs:1: e']);
});

test('NEUTRAL: the counters of trivial loops keep their one letter', () => {
    const loop = 'fn probe(items: &[u8]) {\n    for i in 0..items.len() {\n        for (j, k) in items.iter().enumerate() {}\n    }\n}\n';
    assert.deepEqual(oneLetterBindings('probe.rs', loop), []);
});

test('INVERSE: a short name that says something, a letter in a string, a char literal or a lifetime is not refused', () => {
    const meaningful = 'fn probe<\'a>(ok: &\'a str) -> bool {\n    let at = ok.find(\'#\');\n    let said = "a b (c, d)";\n    at.is_some() && said.contains(\'\\n\') // let x = 1\n}\n';
    assert.deepEqual(oneLetterBindings('probe.rs', meaningful), []);
});

test('DERIVED: no binding of the surfaces\' sources is named by one letter', () => {
    const found = surfaceSources().flatMap(([file, text]) => oneLetterBindings(file, text));
    assert.deepEqual(found, []);
});
