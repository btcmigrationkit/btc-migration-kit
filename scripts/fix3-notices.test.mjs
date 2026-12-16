// Correction of the third audit, finding "each file of the release that links crates under a licence
// asking for its notice carries those notices" (scripts/audit3-claims.test.mjs): the release writes
// THIRD-PARTY-LICENSES.txt (node scripts/third-party.mjs --licences cli|window FILE) into each
// command-line archive and, as a resource of the app, into each bundle of the window. Five classes.
//
//   node --test scripts/fix3-notices.test.mjs     (cargo reads the lock files and the crates' sources)
//
//   PASSING   the text holds every licence and notice file of each package as the package carries it,
//             a text several carry written once; the command line's file names the seven crates the
//             audit found asking for their notice, each with its own text or said to carry none;
//   BREAKING  a crate with no folder or no licence, an unknown section, a command line without its
//             file: refused, nothing written; a folder of the command line without the file is
//             refused by the job that signs and attaches it;
//   NEUTRAL   the text depends on the packages' files only, not on the order they are listed in nor on
//             their line ends; THIRD-PARTY-NOTICES.md and its sections are as before;
//   INVERSE   from the file back to the lock file: the crates it lists are those THIRD-PARTY-NOTICES.md
//             lists for the section, and every text it carries is a file of a package, byte for byte;
//   DERIVED   the workflow writes the file into each archive and gives it to every packaging of the
//             window, under one name, and the documents say so.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { parseYaml, readWorkflow } from './release-signing.mjs';
import { LICENCES, NOTICES, ROOT, collect, licenceFilesOf, licencesText, packagesOf } from './third-party.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const DOC = parseYaml(readWorkflow());

/** Packages in folders of their own: { 'name@version': { files: { NAME: text }, authors, repository } }. */
function fixture(packages) {
    const dir = mkdtempSync(join(tmpdir(), 'fix3-notices-'));
    const map = new Map();
    for (const [id, p] of Object.entries(packages)) {
        const at = join(dir, id.replace('@', '-'));
        mkdirSync(at);
        writeFileSync(join(at, 'Cargo.toml'), '[package]\n');
        for (const [name, text] of Object.entries(p.files ?? {})) writeFileSync(join(at, name), text);
        map.set(id, { dir: at, authors: p.authors ?? [], repository: p.repository ?? null, licenseFile: null });
    }
    return { map, done: () => rmSync(dir, { recursive: true, force: true }) };
}
/** One section's rows as collect() gives them. */
const rowsOf = (list) => new Map(list.map(([name, version, license]) => [`${name}@${version}`, { name, version, license, programs: new Set(['bmk']), systems: new Set(['macOS', 'Linux', 'Windows']) }]));
const MIT = 'MIT License\n\nCopyright (c) 2020 Someone\n\nPermission is hereby granted, free of charge, to any person obtaining a copy.\n';
const APACHE = '                                 Apache License\n                           Version 2.0, January 2004\n';
/** The groups of a file's TEXTS: [{ names, text }]. */
function groupsOf(text) {
    const rule = '='.repeat(100);
    const end = text.search(/\n={100}\n\d+ CRATES WHOSE PACKAGE CARRIES NO LICENCE FILE\n/);
    const parts = text.slice(0, end < 0 ? text.length : end).split(`\n${rule}\n`);
    const out = [];
    for (let k = 1; k + 1 < parts.length; k += 2) out.push({ names: parts[k], text: parts[k + 1].replace(/^\n/, '') });
    return out;
}
let REAL;
const real = () => (REAL ??= licencesText('cli'));

// ---- PASSING

test('PASSING: every licence and notice file of each package is written as the package carries it, a text several carry written once, under all of their names', () => {
    const f = fixture({
        'alpha@1.0.0': { files: { 'LICENSE-MIT': MIT, 'LICENSE-APACHE': APACHE } },
        'beta@2.1.0': { files: { LICENSE: MIT, NOTICE: 'Beta includes code by Gamma.\n' } },
        'delta@0.3.0': { files: { 'COPYING.txt': 'Delta, under the terms below.\n', 'README.md': 'not a licence\n' } },
    });
    try {
        const text = licencesText('cli', { sections: { cli: rowsOf([['alpha', '1.0.0', 'MIT OR Apache-2.0'], ['beta', '2.1.0', 'MIT'], ['delta', '0.3.0', 'Zlib']]) }, packages: f.map });
        const groups = groupsOf(text);
        assert.deepEqual(groups.map((g) => g.names).slice(0, 4), ['alpha 1.0.0 (LICENSE-APACHE)', 'alpha 1.0.0 (LICENSE-MIT), beta 2.1.0 (LICENSE)', 'beta 2.1.0 (NOTICE)', 'delta 0.3.0 (COPYING.txt)']);
        assert.equal(groups[1].text, MIT, 'the MIT text, once, as both packages carry it');
        assert.equal(groups[2].text, 'Beta includes code by Gamma.\n');
        assert.ok(!text.includes('not a licence'), 'a file that is not a licence or a notice is left out');
        assert.match(text, /^3 CRATES$/m);
        assert.match(text, /^4 TEXTS$/m);
        assert.match(text, /^ {2}alpha 1\.0\.0 {2}MIT OR Apache-2\.0 {2}\(all\)$/m);
    } finally {
        f.done();
    }
});

test('PASSING: the command line\'s file names the seven crates the audit found asking for their notice, each with its own text or said to carry none', () => {
    const text = real();
    const listed = (name) => new RegExp(`^ {2}${name} \\S+ {2}`, 'm');
    const groups = groupsOf(text);
    const bare = text.slice(text.indexOf('CRATES WHOSE PACKAGE CARRIES NO LICENCE FILE'));
    for (const name of ['bbqr', 'bech32', 'data-encoding', 'ur', 'zmij', 'hex_lit', 'minicbor']) {
        assert.match(text, listed(name), `${name} is listed`);
        const carried = groups.some((g) => g.names.split(', ').some((n) => n.startsWith(`${name} `)));
        const said = new RegExp(`^ {2}${name} \\S+: `, 'm').test(bare);
        assert.ok(carried !== said, `${name}: its text, or said to carry none (${carried}, ${said})`);
    }
    assert.match(bare, /^ {2}hex_lit 0\.1\.1: MITNFA; authors: /m, 'hex_lit carries no licence file: named with its licence and authors');
});

// ---- BREAKING

test('BREAKING: a crate with no folder or no licence, an unknown section, a command line without its file: each refused, nothing written', () => {
    const f = fixture({ 'alpha@1.0.0': { files: { LICENSE: MIT } } });
    try {
        assert.throws(() => licencesText('cli', { sections: { cli: rowsOf([['alpha', '1.0.0', 'MIT'], ['ghost', '0.0.1', 'MIT']]) }, packages: f.map }), /ghost 0\.0\.1 has no folder in the lock file's packages/);
        assert.throws(() => licencesText('cli', { sections: { cli: rowsOf([['alpha', '1.0.0', null]]) }, packages: f.map }), /alpha 1\.0\.0 declares no licence/);
        assert.throws(() => licencesText('wasm', { sections: {}, packages: f.map }), /no such section: wasm/);
    } finally {
        f.done();
    }
    const dir = mkdtempSync(join(tmpdir(), 'fix3-notices-run-'));
    try {
        for (const args of [['--licences'], ['--licences', 'cli'], ['--licences', 'everything', join(dir, 'out.txt')]]) {
            const r = spawnSync(process.execPath, [join(ROOT, 'scripts', 'third-party.mjs'), ...args], { encoding: 'utf8' });
            assert.equal(r.status, 2, args.join(' '));
            assert.match(r.stderr, /usage: node scripts\/third-party\.mjs --licences cli\|window FILE/);
        }
        assert.ok(!existsSync(join(dir, 'out.txt')));
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('BREAKING: a folder of the command line without THIRD-PARTY-LICENSES.txt is refused by the job that signs and attaches it', () => {
    const step = DOC.jobs.cli.steps.find((s) => (s.name ?? '').startsWith('Unpacked into dist'));
    const NAME = 'bmk-0.1.3-x86_64-unknown-linux-gnu';
    const dir = mkdtempSync(join(tmpdir(), 'fix3-notices-cli-'));
    try {
        const src = join(dir, 'src', NAME);
        mkdirSync(src, { recursive: true });
        for (const n of ['bmk', 'bmk-facts', 'bmk-custody', 'bmk-api', 'README.md', 'LICENSE-MIT', 'LICENSE-APACHE']) writeFileSync(join(src, n), `${n}\n`);
        mkdirSync(join(dir, 'work', 'artifact'), { recursive: true });
        spawnSync('tar', ['-cf', join(dir, 'work', 'artifact', `${NAME}.tar`), '-C', join(dir, 'src'), NAME]);
        // The job gives the matrix's archive kind to its scripts as a variable (BMK-SURF-05).
        const r = spawnSync('bash', ['-e', '-c', step.run], { cwd: join(dir, 'work'), encoding: 'utf8', env: { PATH: process.env.PATH, BMK_NAME: NAME, MATRIX_ARCHIVE: 'tar.gz' } });
        assert.notEqual(r.status, 0);
        assert.match(r.stderr, /THIRD-PARTY-LICENSES\.txt is not a plain file of the build/);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

// ---- NEUTRAL

test('NEUTRAL: the text depends on the packages\' files only, not on the order they are given in nor on their line ends; THIRD-PARTY-NOTICES.md and its sections are as before', () => {
    const lf = fixture({ 'alpha@1.0.0': { files: { 'LICENSE-MIT': MIT } }, 'beta@2.1.0': { files: { LICENSE: `${MIT}\n\n` } } });
    const crlf = fixture({ 'beta@2.1.0': { files: { LICENSE: MIT.replaceAll('\n', '\r\n') } }, 'alpha@1.0.0': { files: { 'LICENSE-MIT': MIT.replaceAll('\n', '\r\n') } } });
    try {
        const rows = [['alpha', '1.0.0', 'MIT'], ['beta', '2.1.0', 'MIT']];
        const one = licencesText('cli', { sections: { cli: rowsOf(rows) }, packages: lf.map });
        const two = licencesText('cli', { sections: { cli: rowsOf([...rows].reverse()) }, packages: crlf.map });
        assert.equal(one, two);
        assert.equal(groupsOf(one).length, 1, 'the same text, with or without its trailing blank lines, is one text');
        assert.deepEqual(licenceFilesOf(lf.map.get('alpha@1.0.0').dir), [{ name: 'LICENSE-MIT', text: MIT }]);
    } finally {
        lf.done();
        crlf.done();
    }
    // The file of the repository and the sections it is made of do not move.
    const before = read(NOTICES);
    const dir = mkdtempSync(join(tmpdir(), 'fix3-notices-out-'));
    try {
        const r = spawnSync(process.execPath, [join(ROOT, 'scripts', 'third-party.mjs'), '--licences', 'cli', join(dir, 'sub', LICENCES)], { encoding: 'utf8' });
        assert.equal(r.status, 0, r.stderr);
        assert.equal(readFileSync(join(dir, 'sub', LICENCES), 'utf8'), real(), 'the program writes what the function gives, its folder made');
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
    assert.equal(read(NOTICES), before, `${NOTICES} untouched`);
    assert.deepEqual(Object.keys(collect(() => '')), ['cli', 'window', 'wasm']);
    assert.deepEqual(Object.keys(collect(() => '', ['window'])), ['window']);
});

// ---- INVERSE

test('INVERSE: the crates the command line\'s file lists are those THIRD-PARTY-NOTICES.md lists for it, and every text it carries is a file of one of their packages, byte for byte', () => {
    const text = real();
    const listed = [...text.slice(0, text.indexOf(' TEXTS\n')).matchAll(/^ {2}(\S+) (\S+) {2}/gm)].map((m) => `${m[1]}@${m[2]}`).sort();
    const notices = read(NOTICES);
    const table = notices.slice(notices.indexOf('## The command line'), notices.indexOf('## The window'));
    const rows = [...table.matchAll(/^\| ([^ |]+) \| ([^ |]+) \|/gm)].filter((m) => m[1] !== 'Crate' && m[1] !== '---').map((m) => `${m[1]}@${m[2]}`).sort();
    assert.deepEqual(listed, rows);
    const packages = packagesOf('Cargo.toml');
    let checked = 0;
    for (const g of groupsOf(text)) {
        for (const name of g.names.split(', ')) {
            const m = /^(\S+) (\S+) \((.+)\)$/.exec(name);
            const files = licenceFilesOf(packages.get(`${m[1]}@${m[2]}`).dir);
            assert.equal(files.find((f) => f.name === m[3])?.text, g.text, name);
            checked++;
        }
    }
    assert.ok(checked > 40, `${checked} files of packages`);
});

// ---- DERIVED

test('DERIVED: the workflow writes the file into each command-line archive and gives it to every packaging of the window, under one name, and the documents say so', () => {
    const folder = DOC.jobs['cli-build'].steps.find((s) => /for b in /.test(s.run ?? '')).run;
    assert.ok(folder.includes(`node scripts/third-party.mjs --licences cli "dist/$BMK_NAME/${LICENCES}"`));
    const written = DOC.jobs['window-build'].steps.find((s) => /--licences window/.test(s.run ?? ''));
    assert.equal(written.run.trim(), `node scripts/third-party.mjs --licences window notices/${LICENCES}`);
    const build = DOC.jobs['window-build'].steps.findIndex((s) => s.name === 'Build the window');
    assert.ok(DOC.jobs['window-build'].steps.indexOf(written) < build, 'written before the window is built and packaged');
    const resources = JSON.parse(DOC.env.NOTICES_CONFIG).bundle.resources;
    assert.deepEqual(resources, { [`../../notices/${LICENCES}`]: LICENCES }, 'from desktop/src-tauri, the file window-build writes, under the same name in the app');
    const bundles = Object.values(DOC.jobs).flatMap((j) => j.steps ?? []).filter((s) => /\bcargo tauri bundle\b/.test(s.run ?? ''));
    assert.equal(bundles.length, 3);
    for (const s of bundles) assert.match(s.run, /cargo tauri bundle [^\n]*--config "\$NOTICES_CONFIG"/, s.name);
    for (const doc of ['docs/RELEASING.md', 'docs/guide/install.md']) assert.ok(read(doc).includes(`\`${LICENCES}\``), doc);
    assert.ok(read('docs/RELEASING.md').includes('`node scripts/third-party.mjs --licences cli`'));
});
