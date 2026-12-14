// The third-party components of each program a release distributes, written to THIRD-PARTY-NOTICES.md
// by cargo from the lock files, with no tool to install (step `repo` of scripts/ci.sh):
//
//   node scripts/third-party.mjs           writes THIRD-PARTY-NOTICES.md
//   node scripts/third-party.mjs --check   exit 1 if THIRD-PARTY-NOTICES.md is not the one the lock files give
//   node scripts/third-party.mjs --licences cli|window FILE
//                                          writes FILE, the THIRD-PARTY-LICENSES.txt a release puts in
//                                          each command-line archive (cli) or each bundle of the window
//                                          (window, a resource of the app): every crate of the section
//                                          with each licence and notice file its package carries, as
//                                          the package carries it (.github/workflows/release.yml)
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
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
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
export function collect(tree = treeOf, only = null) {
    const sections = {};
    for (const p of PROGRAMS) {
        if (only && !only.includes(p.section)) continue;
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

// ---- THIRD-PARTY-LICENSES.txt: the texts themselves, for the files of a release.

/** The name of the file each command-line archive and each bundle of the window carries. */
export const LICENCES = 'THIRD-PARTY-LICENSES.txt';
/** A file at the root of a package that carries its licence or its notices. */
export const LICENCE_FILE = /^(licen[cs]e|copying|notice|copyright|unlicense)/i;
/** What each section's file covers, and where the kit's own licence is for it. */
export const LICENCE_SECTIONS = {
    cli: { title: 'the command line: bmk, bmk-facts, bmk-custody and bmk-api', own: 'LICENSE-MIT and LICENSE-APACHE, beside this file in the archive' },
    window: { title: 'the window: BTC Migration Kit', own: 'its two texts end this file' },
};
const RULE = '='.repeat(100);

/** Every package of a manifest's lock file, by `name@version`: its folder, its authors, its repository and the licence file its Cargo.toml names (`cargo metadata --locked`). */
export function packagesOf(manifest, root = ROOT) {
    const meta = JSON.parse(
        execFileSync('cargo', ['metadata', '--locked', '--format-version', '1', '--manifest-path', join(root, manifest)], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] }),
    );
    return new Map(meta.packages.map((p) => [`${p.name}@${p.version}`, { dir: dirname(p.manifest_path), authors: p.authors ?? [], repository: p.repository ?? null, licenseFile: p.license_file ?? null }]));
}

/** A text as this file writes it: line ends as LF, no trailing space at its end, one final line end. */
const asText = (bytes) => `${String(bytes).replace(/\r\n?/g, '\n').replace(/\s+$/, '')}\n`;

/** The licence and notice files of a package's folder, [{ name, text }] by name: those at its root, and the file its Cargo.toml names. */
export function licenceFilesOf(dir, licenseFile = null) {
    const names = readdirSync(dir, { withFileTypes: true }).filter((e) => e.isFile() && LICENCE_FILE.test(e.name)).map((e) => e.name);
    if (licenseFile && !names.includes(licenseFile) && existsSync(join(dir, licenseFile))) names.push(licenseFile);
    return [...new Set(names)].sort().map((name) => ({ name, text: asText(readFileSync(join(dir, name), 'utf8')) }));
}

/**
 * The text of THIRD-PARTY-LICENSES.txt for one section (cli or window): every crate compiled into its
 * programs on at least one target of the release, with the licence its Cargo.toml declares, then every
 * licence and notice file its package carries, as the package carries it; a text several packages
 * carry is written once, under all of their names. A crate whose package carries none is named with
 * its licence, its authors and its repository, never with a text it does not carry. For the window,
 * the other components it carries and the kit's own two licences follow. Throws when a crate has no
 * folder or declares no licence: a file that leaves one out is not written.
 */
export function licencesText(section, { sections = collect(treeOf, [section]), packages, files = licenceFilesOf, read = (f) => readFileSync(join(ROOT, f), 'utf8') } = {}) {
    const about = LICENCE_SECTIONS[section];
    if (!about) throw new Error(`no such section: ${section} (cli or window)`);
    const manifest = PROGRAMS.find((p) => p.section === section).manifest;
    const known = packages ?? packagesOf(manifest);
    const rows = sorted(sections[section] ?? new Map());
    const faults = licenceFaults(rows);
    const texts = new Map();
    const bare = [];
    for (const r of rows) {
        const id = `${r.name}@${r.version}`;
        const pkg = known.get(id);
        if (!pkg) {
            faults.push(`${r.name} ${r.version} has no folder in the lock file's packages`);
            continue;
        }
        const found = files(pkg.dir, pkg.licenseFile);
        if (found.length === 0) bare.push({ ...r, ...pkg });
        for (const f of found) {
            if (!texts.has(f.text)) texts.set(f.text, []);
            texts.get(f.text).push(`${r.name} ${r.version} (${f.name})`);
        }
    }
    if (faults.length > 0) throw new Error(faults.join('; '));
    const systems = Object.keys(SYSTEMS);
    const lines = [
        `Third-party licences of the BTC Migration Kit: ${about.title}`,
        '',
        `Written when the release was built, by "node scripts/third-party.mjs --licences ${section}", from the`,
        `lock file of its tag (${manifest.replace('Cargo.toml', 'Cargo.lock')}). Each crate compiled into it on at least one system`,
        'of the release is listed with the licence its Cargo.toml declares; then come the licence and notice',
        'files each package carries, as the package carries them. A text that several packages carry is',
        'written once, under all of their names. A crate whose package carries no such file is named with',
        'its licence, its authors and its repository.',
        `The kit's own licence is MIT OR Apache-2.0: ${about.own}.`,
        '',
        `${rows.length} CRATES`,
        '',
        ...rows.map((r) => `  ${r.name} ${r.version}  ${r.license}  (${systemsOf(r, systems)})`),
        '',
        `${texts.size} TEXTS`,
    ];
    const groups = [...texts].map(([text, names]) => ({ text, names })).sort((a, b) => a.names[0].localeCompare(b.names[0]) || a.text.localeCompare(b.text));
    for (const g of groups) lines.push('', RULE, g.names.join(', '), RULE, '', g.text.replace(/\n$/, ''));
    lines.push('', RULE, `${bare.length} CRATES WHOSE PACKAGE CARRIES NO LICENCE FILE`, RULE, '');
    for (const b of bare) lines.push(`  ${b.name} ${b.version}: ${b.license}; authors: ${b.authors.length ? b.authors.join(', ') : 'none declared'}; repository: ${b.repository ?? 'none declared'}`);
    if (section === 'window') {
        for (const c of OTHER_COMPONENTS.filter((x) => /the window/.test(x.in))) {
            for (const f of c.files.filter((x) => /LICENSE/.test(x) && x.startsWith('desktop/'))) lines.push('', RULE, `${c.name} ${c.version === 'not recorded' ? '' : `${c.version} `}(${c.license}): ${f}`, RULE, '', asText(read(f)).replace(/\n$/, ''));
        }
        for (const f of ['LICENSE-MIT', 'LICENSE-APACHE']) lines.push('', RULE, `The BTC Migration Kit (MIT OR Apache-2.0): ${f}`, RULE, '', asText(read(f)).replace(/\n$/, ''));
    }
    return `${lines.join('\n')}\n`;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const at = process.argv.indexOf('--licences');
    if (at >= 0) {
        const [section, out] = process.argv.slice(at + 1, at + 3);
        if (!LICENCE_SECTIONS[section] || !out) {
            console.error('usage: node scripts/third-party.mjs --licences cli|window FILE');
            process.exit(2);
        }
        try {
            const text = licencesText(section);
            mkdirSync(dirname(resolve(out)), { recursive: true });
            writeFileSync(resolve(out), text);
            console.log(`third-party: ${out}: ${section}, ${text.length} bytes`);
            process.exit(0);
        } catch (e) {
            console.error(`third-party: ${e.message}`);
            process.exit(1);
        }
    }
    const check = process.argv.includes('--check');
    const sections = collect();
    if (!check) writeFileSync(join(ROOT, NOTICES), render(sections));
    const found = findings({ sections });
    for (const f of found) console.error(`third-party: ${f}`);
    if (found.length === 0) console.log(`third-party: ${NOTICES} lists ${Object.entries(sections).map(([s, rows]) => `${rows.size} crates for ${s}`).join(', ')}`);
    process.exit(found.length === 0 ? 0 : 1);
}
