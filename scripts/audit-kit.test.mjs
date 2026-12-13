// Audit of 2026-12-13: the supply chain, the CI and the address-check page, each verdict held here
// (node --test scripts/audit-kit.test.mjs, step `repo` of scripts/ci.sh). Five classes.
//
//   PASSING   every action of every workflow is pinned to a commit and every download checked; the
//             page checks its module's SHA-256 before it runs it, and refuses a recovery phrase
//             written on a line without repeating it;
//   BREAKING  a workflow comment that says its actions are not pinned yet, when they are (fixed by the
//             audit); a lock file of code the kit ships that cargo-deny never reads (RED until the
//             window's lot runs cargo-deny on desktop/src-tauri); a phrase written one word per line
//             not named as a phrase by the module (fixed in bmk-inputs, the module rebuilt; the page's
//             own reading of a paste, web/app.js, is the download page's lot);
//             with CARGO_TARGET_DIR set, the steps that run a built binary looked in target/ (vectors
//             and desktop fixed by the audit in scripts/ci.sh, wasm/module.test.mjs fixed since);
//   NEUTRAL   the page keeps nothing on the device and sends nothing to anyone it does not list;
//   INVERSE   the site is published from main only, after every job of the CI passed on that commit;
//   DERIVED   the digest the page checks is the one of the module the build copies, and the module's
//             manifest names the same bytes.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT, repoFiles, uncheckedDownloads, unpinnedActions } from './repo-checks.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const WORKFLOWS = repoFiles().filter((f) => f.startsWith('.github/workflows/'));

/** The comments of a workflow, as one text: each comment's words, the lines joined by a space. */
const commentsOf = (text) =>
    text.split('\n').map((l) => /(?:^|\s)#\s?(.*)$/.exec(l)?.[1]).filter((c) => c !== undefined).join(' ');

/** What a workflow's comments say of its actions that is untrue once each is pinned to a commit. */
export function staleClaims(text) {
    const said = commentsOf(text);
    const out = [];
    if (unpinnedActions(text).length === 0) {
        if (/named by their major version/i.test(said)) out.push('the actions are named by their major version');
        if (/(is|are) to be pinned/i.test(said)) out.push('the actions are still to be pinned');
    }
    return out;
}

/** The directories holding a Cargo.lock of code the kit ships: the proofs of concept and the fuzz targets aside. */
export function shippedLockDirs(files) {
    return files
        .filter((f) => f === 'Cargo.lock' || f.endsWith('/Cargo.lock'))
        .map((f) => (f === 'Cargo.lock' ? '.' : f.slice(0, -'/Cargo.lock'.length)))
        .filter((d) => !d.startsWith('pocs/') && !d.startsWith('fuzz'));
}

/** Whether scripts/ci.sh runs cargo-deny on the lock file of `dir`. */
export function denied(ci, dir) {
    const deny = ci.split('\n').filter((l) => /cargo-deny|CARGO_DENY/.test(l) && /\bcheck\b/.test(l));
    if (dir === '.') return deny.some((l) => !/manifest-path|cd /.test(l));
    return deny.some((l) => l.includes(dir)) || ci.split('\n').some((l) => l.includes(`cd ${dir}`) && /deny/.test(l));
}

test('PASSING: every action of every workflow is pinned to a commit, and every download is checked by its SHA-256', () => {
    assert.ok(WORKFLOWS.length >= 2, WORKFLOWS.join(' '));
    for (const f of WORKFLOWS) {
        const text = read(f);
        assert.deepEqual(unpinnedActions(text), [], f);
        assert.deepEqual(uncheckedDownloads(text), [], f);
    }
});

test('PASSING: the page checks the SHA-256 of its module before it runs it, and stops on a difference', () => {
    const app = read('web/app.js');
    const digest = app.indexOf("crypto.subtle.digest('SHA-256', bytes)");
    const compare = app.indexOf("if (digest !== data.wasm_sha256) throw new Error('digest');");
    const run = app.indexOf('await init({ module_or_path: bytes });');
    assert.ok(digest > 0 && compare > digest && run > compare, 'the digest is computed, compared, then the module runs');
    // The module runs from the bytes that were hashed, not from a second fetch.
    assert.equal((app.match(/fetch\(new URL\('\.\/pkg\/bmk_wasm_bg\.wasm'/g) ?? []).length, 1);
});

const PHRASE = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';

/** The kit's module, as the page runs it. */
async function module() {
    const PKG = join(ROOT, 'wasm', 'pkg');
    const glue = await import(join(PKG, 'bmk_wasm.js'));
    glue.initSync({ module: readFileSync(join(PKG, 'bmk_wasm_bg.wasm')) });
    return glue;
}

test('PASSING: the page refuses a recovery phrase written on a line, as a secret, without repeating it', async () => {
    const glue = await module();
    const { readAddress } = await import(join(ROOT, 'web', 'model.js'));
    for (const text of [PHRASE, PHRASE.toUpperCase(), PHRASE.split(' ').map((w, i) => `${i + 1}. ${w}`).join(' ')]) {
        assert.deepEqual(readAddress(text, glue.parse_addresses), { refusal: 'secret' }, text);
        assert.throws(() => glue.parse_addresses(text, 'bitcoin'), (e) => !String(e?.message ?? e).includes('abandon'));
    }
});

// Red on 0.1.0, fixed for the module: a phrase is most often written one word per line, numbered,
// and the module said "not a Bitcoin address" at its first line. The address list now reads a phrase
// across its lines (crate bmk-inputs, secrets::lines_hold_recovery_phrase) and the module of wasm/pkg
// is rebuilt from it. The page's own reading of a paste line by line (web/app.js) is the download
// page's lot, not held here.
test('BREAKING: a recovery phrase written one word per line is named as a recovery phrase', async () => {
    const glue = await module();
    const lines = PHRASE.split(' ').map((w, i) => `${i + 1}. ${w}`).join('\n');
    assert.throws(() => glue.parse_addresses(lines, 'bitcoin'), (e) => !String(e?.message ?? e).includes('abandon'), 'refused, and not repeated');
    let message = '';
    try {
        glue.parse_addresses(lines, 'bitcoin');
    } catch (e) {
        message = String(e?.message ?? e);
    }
    assert.match(message, /recovery phrase/, `the module says: ${message}`);
});

test('BREAKING: no workflow comment says its actions are named by version or still to be pinned when every one is pinned', () => {
    // The finding itself, on the text the CI carried at version 0.1.0.
    const before = '# The actions are named by their major version here; before the repository is opened, each one is\n# to be pinned to the full commit of that version.\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@' + 'd'.repeat(40) + ' # v6\n';
    assert.deepEqual(staleClaims(before), ['the actions are named by their major version', 'the actions are still to be pinned']);
    assert.deepEqual(staleClaims(before.replace('d'.repeat(40), 'v6')), [], 'true while an action is on a tag');
    for (const f of WORKFLOWS) assert.deepEqual(staleClaims(read(f)), [], f);
});

// RED until the window's lot (desktop/, scripts/ci.sh for the window) runs cargo-deny on
// desktop/src-tauri/Cargo.lock: the window is downloadable from 0.1.1, and its Tauri, web view and
// async runtime come from a lock file no licence, source or advisory check reads. THREAT-MODEL.md
// lists it as an open item.
test('BREAKING: every lock file of code the kit ships is read by cargo-deny in the CI', () => {
    const ci = read('scripts/ci.sh');
    const dirs = shippedLockDirs(repoFiles());
    assert.ok(dirs.includes('.') && dirs.includes('desktop/src-tauri'), dirs.join(' '));
    assert.ok(denied(ci, '.'), 'the workspace');
    assert.ok(!denied('step_deny() { "${CARGO_DENY:-cargo-deny}" check --manifest-path x/Cargo.toml; }', '.'), 'a deny of another manifest is not the workspace\'s');
    const missing = dirs.filter((d) => !denied(ci, d));
    assert.deepEqual(missing, [], `cargo-deny never reads the lock file of ${missing.join(', ')}`);
});

/** The scripts scripts/ci.sh runs that run a binary cargo built, and how each is told where it is. */
export const BUILT_BINARY_USERS = [
    ['vectors', 'bench/differential/diff.py', 'BMK_BIN'],
    ['desktop', 'desktop/dev/window.test.mjs', 'BMK_BIN_DIR'],
];

/** The body of a step of scripts/ci.sh. */
function stepOf(ci, step) {
    const start = ci.indexOf(`step_${step}() {`);
    return start < 0 ? '' : ci.slice(start, ci.indexOf('\n}\n', start) + 2);
}

// The pass of the audit ran with CARGO_TARGET_DIR set (the machine's shared build folder): the steps
// vectors and desktop failed on "target/release/bmk: no such file", the scripts looking for the
// binaries in the repository's target/. Fixed in scripts/ci.sh: each such step is told where cargo put
// them.
test('BREAKING: with CARGO_TARGET_DIR set, every step that runs a built binary is told where cargo put it', () => {
    const ci = read('scripts/ci.sh');
    assert.match(ci, /^TARGET_DIR=\$\{CARGO_TARGET_DIR:-target\}$/m);
    for (const [step, script, variable] of BUILT_BINARY_USERS) {
        assert.match(read(script), new RegExp(`process\\.env\\.${variable}|os\\.environ\\.get\\("${variable}"`), `${script} reads ${variable}`);
        const body = stepOf(ci, step);
        assert.ok(body.includes(script), `step ${step} runs ${script}`);
        assert.ok(new RegExp(`${variable}="\\$TARGET_DIR/`).test(body), `step ${step} gives ${script} its ${variable}`);
    }
});

// Red on 0.1.0, fixed: wasm/module.test.mjs built `bmk` with cargo, then ran target/debug/bmk of the
// repository, which is not where cargo wrote it when CARGO_TARGET_DIR is set; the step wasm then
// failed though the module rebuilds byte for byte. It now runs it from wasm/build.mjs's
// cargoTargetDir, which reads CARGO_TARGET_DIR as scripts/ci.sh does.
test('BREAKING: the module\'s test runs the bmk cargo built, wherever CARGO_TARGET_DIR puts it', async () => {
    const test = read('wasm/module.test.mjs');
    const fn = test.slice(test.indexOf('function bmk()'), test.indexOf('\n}\n', test.indexOf('function bmk()')));
    assert.ok(fn.includes("spawnSync('cargo'"), 'it builds bmk with cargo');
    assert.match(fn, /return join\(cargoTargetDir\(process\.env\), 'debug', 'bmk'\);/, 'wasm/module.test.mjs looks for bmk in target/debug whatever CARGO_TARGET_DIR says');
    const { cargoTargetDir, KIT_DIR } = await import(join(ROOT, 'wasm', 'build.mjs'));
    assert.equal(cargoTargetDir({ CARGO_TARGET_DIR: '/shared/build' }), '/shared/build');
    assert.equal(cargoTargetDir({}), join(KIT_DIR, 'target'));
});

test('NEUTRAL: the page keeps nothing on the device and asks no one it does not list', () => {
    const scripts = readdirSync(join(ROOT, 'web')).filter((f) => /\.(js|mjs)$/.test(f) && !/\.test\.mjs$|^(build|smoke|servers|learn|og)\.mjs$/.test(f));
    assert.ok(scripts.includes('app.js') && scripts.includes('esplora-facts.js'), scripts.join(' '));
    for (const f of scripts) {
        const text = read(`web/${f}`);
        for (const api of ['document.cookie', 'localStorage', 'sessionStorage', 'indexedDB', 'sendBeacon', 'serviceWorker', 'XMLHttpRequest', 'WebSocket']) {
            assert.ok(!text.includes(api), `web/${f} uses ${api}`);
        }
    }
    const template = read('web/template.html');
    assert.ok(!/<script[^>]+src="https?:/i.test(template) && !/<link[^>]+href="https?:\/\/(?!btcmigrationkit\.com)/i.test(template.replace(/<link rel="(canonical|alternate)"[^>]*>/g, '')), 'no script or style from another origin');
    // The page says so in its sixteen languages.
    assert.equal(JSON.parse(read('web/i18n/en.json')).privacy.local_2, 'No account, no cookie, no analytics.');
});

test('INVERSE: the site is published from main only, once every job of the CI passed on the same commit', () => {
    const pages = read('.github/workflows/pages.yml');
    assert.match(pages, /workflow_run:\s*\n\s*workflows: \[ci\]\s*\n\s*types: \[completed\]\s*\n\s*branches: \[main\]/);
    assert.match(pages, /if: github\.event\.workflow_run\.conclusion == 'success' && github\.event\.workflow_run\.event == 'push'/);
    assert.match(pages, /ref: \$\{\{ github\.event\.workflow_run\.head_sha \}\}/, 'the commit the CI passed on, not the branch\'s head');
    assert.match(pages, /^permissions: \{\}$/m, 'no right by default');
    assert.ok(!/pull_request/.test(pages));
});

test('DERIVED: the module the page checks is the one its manifest describes, byte for byte', () => {
    const manifest = JSON.parse(read('wasm/pkg/manifest.json'));
    const wasm = readFileSync(join(ROOT, 'wasm', 'pkg', 'bmk_wasm_bg.wasm'));
    const sha = createHash('sha256').update(wasm).digest('hex');
    const entries = JSON.stringify(manifest);
    assert.ok(entries.includes(sha), 'the manifest names the SHA-256 of the module in wasm/pkg');
    assert.match(read('web/build.mjs'), /const wasmSha256 = sha256\(readFileSync\(join\(out, 'pkg', 'bmk_wasm_bg\.wasm'\)\)\);/);
});
