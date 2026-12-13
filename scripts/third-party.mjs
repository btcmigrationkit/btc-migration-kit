// The third-party components of each program a release distributes, written to THIRD-PARTY-NOTICES.md
// by cargo from the lock files, with no tool to install (step `repo` of scripts/ci.sh):
//
//   node scripts/third-party.mjs           writes THIRD-PARTY-NOTICES.md
//   node scripts/third-party.mjs --check   exit 1 if THIRD-PARTY-NOTICES.md is not the one the lock files give
//
// For each program (the command line's four, the window, the WebAssembly module), the crates compiled
// into it on at least one target of the release: `cargo tree --locked -e normal,no-proc-macro
// --target TARGET` of the program's crate, from Cargo.lock or desktop/src-tauri/Cargo.lock, with each
// package's licence (`{l}`, the SPDX expression its Cargo.toml declares). cargo tree resolves features
// as a build does; the graph of `cargo metadata` does not, and lists crates no build of the release
// compiles (libloading, for the window on Linux, which cargo tree finds on no target). Normal
// dependencies only: build-only and test-only dependencies, and procedural macros (which run in the
// compiler, for the machine that builds, and are not part of the program), are not listed; neither
// are the kit's own crates (MIT OR Apache-2.0), which come by path. Without the procedural macros,
// the list depends on the target alone, never on the machine that writes it. The components that are not crates (the fonts, the icons and the QR code library the pages
// carry) are listed from OTHER_COMPONENTS, each file checked to be there.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
export const NOTICES = 'THIRD-PARTY-NOTICES.md';

/** The systems of a release and the targets each is built for (.github/workflows/release.yml). */
export const SYSTEMS = {
    macOS: ['aarch64-apple-darwin', 'x86_64-apple-darwin'],
    Linux: ['x86_64-unknown-linux-gnu'],
    Windows: ['x86_64-pc-windows-msvc'],
};

/** The programs a release distributes: the crate each is built from, in which workspace, for which targets. */
export const PROGRAMS = [
    { section: 'cli', program: 'bmk', crate: 'bmk-cli', manifest: 'Cargo.toml', systems: SYSTEMS },
    { section: 'cli', program: 'bmk-facts', crate: 'bmk-sources', manifest: 'Cargo.toml', systems: SYSTEMS },
    { section: 'cli', program: 'bmk-custody', crate: 'bmk-custody', manifest: 'Cargo.toml', systems: SYSTEMS },
    { section: 'cli', program: 'bmk-api', crate: 'bmk-api', manifest: 'Cargo.toml', systems: SYSTEMS },
    { section: 'window', program: 'BTC Migration Kit', crate: 'bmk-desktop', manifest: 'desktop/src-tauri/Cargo.toml', systems: SYSTEMS },
    { section: 'wasm', program: 'bmk_wasm_bg.wasm', crate: 'bmk-wasm', manifest: 'Cargo.toml', systems: { WebAssembly: ['wasm32-unknown-unknown'] } },
];

/** What the pages carry that is not a crate: name, version, licence, where, which pages, its licence file. */
export const OTHER_COMPONENTS = [
    { name: 'Inter (font)', version: 'not recorded', license: 'OFL-1.1', url: 'https://github.com/rsms/inter', files: ['desktop/ui/fonts/LICENSE-Inter.txt', 'web/fonts/LICENSE-Inter.txt'], in: 'the window and the site' },
    { name: 'Lucide (icons, the paths written in icons.js)', version: 'not recorded', license: 'ISC', url: 'https://lucide.dev', files: ['desktop/ui/LICENSE-Lucide.txt', 'web/LICENSE-Lucide.txt'], in: 'the window and the site' },
    { name: 'qrcode-generator', version: '2.0.4', license: 'MIT', url: 'https://github.com/kazuhikoarase/qrcode-generator', files: ['desktop/ui/vendor/qrcode-generator-2.0.4.mjs', 'desktop/ui/vendor/LICENSE-qrcode-generator.txt'], in: 'the window' },
];

/**
 * The third-party crates of one `cargo tree --prefix none --format '{p}|{l}'` output: each line
 * `name vVERSION[ (path or proc-macro)]|LICENCE[ (*)]`; a package of a path (the kit's own) and a
 * procedural macro are left out. Returns [{ name, version, license }], each once, sorted. Throws on
 * a line of another form.
 */
export function parseTree(text) {
    const out = new Map();
    for (const line of text.split('\n').filter(Boolean)) {
        const m = /^(\S+) v(\S+)(?: \(([^)]*)\))?\|(.*?)(?: \(\*\))?$/.exec(line);
        if (!m) throw new Error(`cargo tree gave a line this script does not read: ${line}`);
        const [, name, version, note, license] = m;
        if (note) continue;
        out.set(`${name}@${version}`, { name, version, license: license || null });
    }
    return [...out.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version, undefined, { numeric: true }));
}

/** The faults of a list of crates: a crate without a declared licence. */
export const licenceFaults = (crates) => crates.filter((c) => !c.license).map((c) => `${c.name} ${c.version} declares no licence`);

/** `cargo tree` of one program's crate for one target, from its lock file as it is: what parseTree reads. */
export function treeOf(manifest, crate, target, root = ROOT) {
    return execFileSync('cargo', ['tree', '--locked', '--manifest-path', join(root, manifest), '-p', crate, '--target', target, '-e', 'normal,no-proc-macro', '--prefix', 'none', '--format', '{p}|{l}'], {
        encoding: 'utf8',
        maxBuffer: 64 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'pipe'],
    });
}

/**
 * Every program's crates, by system: { section: Map(`name@version` -> { name, version, license,
 * programs: Set, systems: Set }) }. `tree(manifest, crate, target)` gives what treeOf gives.
 */
export function collect(tree = treeOf) {
    const sections = {};
    for (const p of PROGRAMS) {
        const rows = (sections[p.section] ??= new Map());
        for (const [system, targets] of Object.entries(p.systems)) {
            for (const target of targets) {
                for (const c of parseTree(tree(p.manifest, p.crate, target))) {
                    const id = `${c.name}@${c.version}`;
                    if (!rows.has(id)) rows.set(id, { ...c, programs: new Set(), systems: new Set() });
                    rows.get(id).programs.add(p.program);
                    rows.get(id).systems.add(system);
                }
            }
        }
    }
    return sections;
}

const sorted = (rows) => [...rows.values()].sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version, undefined, { numeric: true }));
const systemsOf = (row, all) => (all.every((s) => row.systems.has(s)) ? 'all' : all.filter((s) => row.systems.has(s)).join(', '));
const cell = (text) => String(text).replace(/\|/g, '\\|');

/** The text of THIRD-PARTY-NOTICES.md for what collect() gave. */
export function render(sections) {
    const cliPrograms = PROGRAMS.filter((p) => p.section === 'cli').map((p) => p.program);
    const systems = Object.keys(SYSTEMS);
    const all = new Map();
    for (const rows of Object.values(sections)) for (const [id, row] of rows) all.set(id, row);
    const licences = new Map();
    for (const row of all.values()) licences.set(row.license, (licences.get(row.license) ?? 0) + 1);
    const lines = [
        '# Third-party components',
        '',
        'The crates and other components each program of a release is built from, besides the kit\'s own',
        'crates (MIT OR Apache-2.0, [LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).',
        '',
        'Written by `node scripts/third-party.mjs` from the lock files (`Cargo.lock`,',
        '`desktop/src-tauri/Cargo.lock`) with `cargo tree`, for the targets of the release; `node',
        'scripts/third-party.mjs --check` (step `repo` of `scripts/ci.sh`) fails when this file is not the',
        'one the lock files give. A crate is listed when it is compiled into the program on at least one',
        'target: the program\'s normal dependencies and theirs; build-only and test-only dependencies, and',
        'the procedural macros that run in the compiler, are not. Each licence is the SPDX expression the',
        'crate\'s `Cargo.toml` declares, as written there; its text is in the crate\'s source at that',
        'version, on [crates.io](https://crates.io). No component is proprietary.',
        '',
        '## Licences',
        '',
        '| Licence | Crates |',
        '| --- | --- |',
        ...[...licences].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([l, n]) => `| ${cell(l)} | ${n} |`),
        '',
        `## The command line: ${cliPrograms.join(', ')}`,
        '',
        `The four programs of each command-line archive. ${sections.cli.size} crates.`,
        '',
        '| Crate | Version | Licence | Programs | Systems |',
        '| --- | --- | --- | --- | --- |',
        ...sorted(sections.cli).map((r) => `| ${r.name} | ${r.version} | ${cell(r.license)} | ${cliPrograms.every((p) => r.programs.has(p)) ? 'all four' : cliPrograms.filter((p) => r.programs.has(p)).join(', ')} | ${systemsOf(r, systems)} |`),
        '',
        '## The window: BTC Migration Kit',
        '',
        `The app of the \`.dmg\`, the Windows installer, the \`.AppImage\` and the \`.deb\`. ${sections.window.size} crates.`,
        '',
        '| Crate | Version | Licence | Systems |',
        '| --- | --- | --- | --- |',
        ...sorted(sections.window).map((r) => `| ${r.name} | ${r.version} | ${cell(r.license)} | ${systemsOf(r, systems)} |`),
        '',
        '## The WebAssembly module',
        '',
        `\`bmk_wasm_bg.wasm\` and its JavaScript, in the npm package \`@btcmigrationkit/wasm\` and on the site. ${sections.wasm.size} crates.`,
        '',
        '| Crate | Version | Licence |',
        '| --- | --- | --- |',
        ...sorted(sections.wasm).map((r) => `| ${r.name} | ${r.version} | ${cell(r.license)} |`),
        '',
        '## Other components of the pages',
        '',
        'The window\'s page and the site carry no npm package and load nothing from another server; these',
        'are copied into the repository, each with its licence:',
        '',
        '| Component | Version | Licence | In | Licence file |',
        '| --- | --- | --- | --- | --- |',
        ...OTHER_COMPONENTS.map((c) => `| [${c.name}](${c.url}) | ${c.version} | ${c.license} | ${c.in} | ${c.files.filter((f) => /LICENSE/.test(f)).map((f) => `[${f}](${f})`).join(', ')} |`),
        '',
        'On Windows the window draws its page with Microsoft Edge WebView2, a component of Windows that the',
        'installer does not carry: if it is missing, the installer downloads Microsoft\'s WebView2',
        'installer from Microsoft ([PRIVACY.md](PRIVACY.md)).',
        '',
    ];
    return lines.join('\n');
}

/** What is wrong: a crate without a licence, a component's file missing, the file not the one the lock files give. */
export function findings({ sections = collect(), read = (f) => (existsSync(join(ROOT, f)) ? readFileSync(join(ROOT, f), 'utf8') : null), exists = (f) => existsSync(join(ROOT, f)) } = {}) {
    const out = [];
    for (const rows of Object.values(sections)) out.push(...licenceFaults([...rows.values()]));
    for (const c of OTHER_COMPONENTS) for (const f of c.files) if (!exists(f)) out.push(`${c.name}: ${f} is not in the repository`);
    const text = read(NOTICES);
    if (text === null) out.push(`${NOTICES} is missing: run node scripts/third-party.mjs`);
    else if (text !== render(sections)) out.push(`${NOTICES} is not the one the lock files give: run node scripts/third-party.mjs`);
    return [...new Set(out)];
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const check = process.argv.includes('--check');
    const sections = collect();
    if (!check) writeFileSync(join(ROOT, NOTICES), render(sections));
    const found = findings({ sections });
    for (const f of found) console.error(`third-party: ${f}`);
    if (found.length === 0) console.log(`third-party: ${NOTICES} lists ${Object.entries(sections).map(([s, rows]) => `${rows.size} crates for ${s}`).join(', ')}`);
    process.exit(found.length === 0 ? 0 : 1);
}
