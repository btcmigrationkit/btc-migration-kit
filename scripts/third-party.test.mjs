// Proofs of scripts/third-party.mjs and of THIRD-PARTY-NOTICES.md (node --test
// scripts/third-party.test.mjs, step `repo` of scripts/ci.sh). Five classes. The real lists come from
// `cargo tree` of the two lock files, read once; the reading of its lines is also proved on lines
// written here.
//
//   PASSING   THIRD-PARTY-NOTICES.md is the one the lock files give; each program lists the crates
//             it is built from, on the systems it is built for;
//   BREAKING  a stale or missing file, a crate without a licence, a component's file missing, a
//             crate that is not in the workspace: each refused, said;
//   NEUTRAL   test-only and build-only dependencies, procedural macros, crates no build compiles,
//             and the kit's own crates are not listed; a crate met twice is listed once; --check
//             writes nothing;
//   INVERSE   the rows read back from the file are the rows computed;
//   DERIVED   the programs and systems are the release's; every crate listed is in its lock file at
//             that version; every licence alone in an expression is one cargo-deny allows; the
//             README and RELEASING.md name the file.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { NOTICES, OTHER_COMPONENTS, PROGRAMS, ROOT, SYSTEMS, collect, findings, licenceFaults, parseTree, render } from './third-party.mjs';
import { parseYaml, readWorkflow } from './release-signing.mjs';

const SECTIONS = collect();
const TEXT = readFileSync(join(ROOT, NOTICES), 'utf8');
const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const names = (section) => new Set([...SECTIONS[section].values()].map((r) => r.name));
const row = (section, name) => [...SECTIONS[section].values()].find((r) => r.name === name);

// ---- PASSING

test('PASSING: THIRD-PARTY-NOTICES.md is the one the lock files give', () => {
    assert.deepEqual(findings({ sections: SECTIONS }), []);
    assert.equal(TEXT, render(SECTIONS));
});

test('PASSING: each program lists the crates it is built from, on the systems it is built for', () => {
    assert.deepEqual([...row('cli', 'bitcoin').programs].sort(), ['bmk', 'bmk-api', 'bmk-custody', 'bmk-facts']);
    assert.deepEqual([...row('cli', 'clap').programs], ['bmk']);
    assert.deepEqual([...row('cli', 'zeroize').programs].sort(), ['bmk', 'bmk-api', 'bmk-custody', 'bmk-facts']);
    assert.deepEqual([...row('window', 'tauri').systems].sort(), ['Linux', 'Windows', 'macOS']);
    assert.deepEqual([...row('window', 'webview2-com').systems], ['Windows']);
    assert.deepEqual([...row('window', 'webkit2gtk').systems], ['Linux']);
    assert.ok(names('window').has('bitcoin'), 'the window carries the kit\'s crates and theirs');
    assert.ok(names('wasm').has('wasm-bindgen'));
    assert.match(TEXT, /^\| tauri \| [0-9.]+ \| Apache-2\.0 OR MIT \| all \|$/m);
});

// ---- BREAKING

test('BREAKING: a stale or missing file, a crate without a licence, a component\'s file missing: each refused, said', () => {
    assert.deepEqual(findings({ sections: SECTIONS, read: () => TEXT.replace('| bitcoin |', '| bitcoin2 |') }), [`${NOTICES} is not the one the lock files give: run node scripts/third-party.mjs`]);
    assert.deepEqual(findings({ sections: SECTIONS, read: () => null }), [`${NOTICES} is missing: run node scripts/third-party.mjs`]);
    assert.ok(findings({ sections: SECTIONS, exists: (f) => !f.startsWith('desktop/ui/vendor/') }).some((f) => /^qrcode-generator: desktop\/ui\/vendor\/.* is not in the repository$/.test(f)));
    assert.deepEqual(licenceFaults([{ name: 'nolicence', version: '1.0.0', license: null }]), ['nolicence 1.0.0 declares no licence']);
    assert.deepEqual(licenceFaults(parseTree('app v1.0.0 (/w/app)|MIT\nx v1.0.0|\n')), ['x 1.0.0 declares no licence']);
});

test('BREAKING: a line of cargo tree the script does not read stops it, and so does a program cargo does not know', () => {
    for (const line of ['bitcoin 0.32.102|CC0-1.0', '├── bitcoin v0.32.102|CC0-1.0', 'bitcoin v0.32.102 CC0-1.0']) {
        assert.throws(() => parseTree(`${line}\n`), /cargo tree gave a line this script does not read/, line);
    }
    assert.throws(() => collect((manifest, crate, target) => {
        const r = spawnSync('cargo', ['tree', '--locked', '--manifest-path', join(ROOT, manifest), '-p', 'bmk-nothing', '--target', target, '-e', 'normal'], { encoding: 'utf8' });
        if (r.status !== 0) throw new Error(r.stderr.trim().split('\n')[0]);
        return r.stdout;
    }), /bmk-nothing/);
});

// ---- NEUTRAL

test('NEUTRAL: test-only and build-only dependencies, procedural macros, crates no build compiles, and the kit\'s own crates are not listed; a crate met twice is listed once', () => {
    const lines = [
        'app v0.1.2 (/w/crates/app)|MIT OR Apache-2.0',
        'lib v0.1.2 (/w/crates/lib)|MIT OR Apache-2.0',
        'serde v1.0.230|MIT OR Apache-2.0',
        'serde_derive v1.0.230 (proc-macro)|MIT OR Apache-2.0',
        'serde v1.0.230|MIT OR Apache-2.0 (*)',
        'lib v0.1.2 (/w/crates/lib)|MIT OR Apache-2.0 (*)',
        'syn v2.0.1|MIT OR Apache-2.0',
        'syn v3.0.10|MIT OR Apache-2.0',
    ];
    assert.deepEqual(parseTree(`${lines.join('\n')}\n`).map((c) => `${c.name}@${c.version}`), ['serde@1.0.230', 'syn@2.0.1', 'syn@3.0.10']);
    // In the real lists: proptest is a test dependency, tauri-build a build dependency, libloading a
    // crate of the window's lock file that no build compiles (cargo metadata lists it, cargo tree not).
    assert.ok(!names('cli').has('proptest') && !names('window').has('tauri-build') && !names('window').has('libloading'));
    assert.ok(!names('cli').has('serde_derive') && !names('cli').has('clap_derive') && names('cli').has('serde'), 'macros run in the compiler, their crates are not the program\'s');
    for (const section of Object.keys(SECTIONS)) for (const name of names(section)) assert.ok(!name.startsWith('bmk-'), `${section}: ${name}`);
});

test('NEUTRAL: --check writes nothing and says the file holds', () => {
    const before = statSync(join(ROOT, NOTICES)).mtimeMs;
    const run = spawnSync(process.execPath, [join(ROOT, 'scripts', 'third-party.mjs'), '--check'], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /^third-party: THIRD-PARTY-NOTICES\.md lists \d+ crates for cli, \d+ crates for window, \d+ crates for wasm\n$/);
    assert.equal(statSync(join(ROOT, NOTICES)).mtimeMs, before);
});

// ---- INVERSE

test('INVERSE: the rows read back from the file are the rows computed, section by section', () => {
    const tableOf = (heading) => {
        const start = TEXT.indexOf(`\n## ${heading}`);
        const end = TEXT.indexOf('\n## ', start + 4);
        return TEXT.slice(start, end < 0 ? undefined : end).split('\n').filter((l) => /^\| [a-z0-9_-]+ \| \d/.test(l)).map((l) => l.split(' | ')[0].slice(2) + '@' + l.split(' | ')[1]);
    };
    const computed = (section) => [...SECTIONS[section].values()].map((r) => `${r.name}@${r.version}`).sort();
    assert.deepEqual(tableOf('The command line').sort(), computed('cli'));
    assert.deepEqual(tableOf('The window').sort(), computed('window'));
    assert.deepEqual(tableOf('The WebAssembly module').sort(), computed('wasm'));
    for (const c of OTHER_COMPONENTS) assert.ok(TEXT.includes(`| [${c.name}](${c.url}) | ${c.version} | ${c.license} |`), c.name);
});

// ---- DERIVED

test('DERIVED: the programs and systems are the release\'s: its command-line programs and targets, its window\'s systems', () => {
    const doc = parseYaml(readWorkflow());
    const workflow = readWorkflow();
    assert.match(workflow, new RegExp(`for b in ${PROGRAMS.filter((p) => p.section === 'cli').map((p) => p.program).join(' ')}; do cp`));
    const cliTargets = doc.jobs.cli.strategy.matrix.include.map((e) => e.target).sort();
    assert.deepEqual(Object.values(SYSTEMS).flat().sort(), cliTargets);
    assert.deepEqual(doc.jobs.window.strategy.matrix.include.map((e) => e.name).sort(), ['linux', 'macos', 'windows']);
});

test('DERIVED: every crate listed is in its lock file at that version; every licence alone in an expression is one cargo-deny allows', () => {
    const lockOf = (file) => new Set([...read(file).matchAll(/^name = "([^"]+)"\nversion = "([^"]+)"/gm)].map((m) => `${m[1]}@${m[2]}`));
    const locks = { cli: lockOf('Cargo.lock'), wasm: lockOf('Cargo.lock'), window: lockOf('desktop/src-tauri/Cargo.lock') };
    const allowed = (file) => new Set([...read(file).split(/^allow = \[/m)[1].split(']')[0].matchAll(/"([^"]+)"/g)].map((m) => m[1]));
    const denies = { cli: allowed('deny.toml'), wasm: allowed('deny.toml'), window: allowed('desktop/src-tauri/deny.toml') };
    for (const [section, rows] of Object.entries(SECTIONS)) {
        for (const r of rows.values()) {
            assert.ok(locks[section].has(`${r.name}@${r.version}`), `${section}: ${r.name} ${r.version}`);
            if (/^[A-Za-z0-9.-]+$/.test(r.license)) assert.ok(denies[section].has(r.license), `${section}: ${r.name} is ${r.license}`);
        }
    }
});

test('DERIVED: the README, RELEASING.md and the code signing policy name the file', () => {
    for (const doc of ['README.md', 'docs/RELEASING.md', 'CODE-SIGNING-POLICY.md']) assert.ok(read(doc).includes('THIRD-PARTY-NOTICES.md'), doc);
});
