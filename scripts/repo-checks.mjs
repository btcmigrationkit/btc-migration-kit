// Checks of the repository itself, before it is opened to the public (scripts/ci.sh, step `repo`):
//
//   links     every relative link of every Markdown file leads to a file of the repository (and, with a
//             #fragment into a Markdown file, to one of its headings);
//   neutral   the kit names no product or company of its authors: it is a neutral tool (the site alone
//             says who makes it, from one file, web/authors.mjs, in three spellings);
//   texts     no em dash and no emoji in any text file; the documents written for people who check
//             their addresses (the guide, SECURITY, CONTRIBUTING, the templates) and every Markdown
//             file a reader meets (all but the proofs of concept's notes in pocs/) say what the chain
//             shows and claim no protection against an attacker of the future; those Markdown files
//             name none of the authors' internal work units (lot M2g, M4d, POC-K4);
//   ci        .github/workflows/ci.yml and desktop.yml run exactly the steps of scripts/ci.sh, each one, and no other;
//   version   the documents that state the kit's version (the README, the threat model, the API
//             stability page, the changelog's first released entry, after its Unreleased section if
//             it has one, the release notes, the window's Cargo.toml, the npm package) state the
//             workspace's, and a release leaves no development version of itself in a text (the
//             notes of pocs/ keep their history);
//   tests     every Rust test (`#[test]`, in the crates, the window, the fuzz targets and the proofs of
//             concept) is named by its class: passing_, breaking_, neutral_, inverse_ or derived_;
//   publish   every crate is published or internal as docs/PUBLISHING.md says, in an order where
//             each comes after the crates it uses; a published crate carries the metadata crates.io
//             shows, its README and the two licence files, documents its public items, uses only
//             published crates, and its documentation names no internal work unit; a link into
//             the repository on GitHub (as a README on crates.io or npm needs) leads to a file of it;
//   brand     every crate's description, the window's and the npm package's name the kit "BTC Migration
//             Kit", and no other way (btc-migration-kit, the migration kit);
//   pins      every `bmk-*` dependency that states a version states the workspace's;
//   readme    the README has one badge for each check of the CI, contents that list its sections,
//             a way back to the top at the end of each, one command in each block of code, said in
//             a line before it, and pictures that are files of the repository.
//
//   node scripts/repo-checks.mjs      every check, one line per finding (exit 1 if any)
//
// Read: the files git tracks, and the new files git does not ignore. Never the build output.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, normalize, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ALLOWED_NAMES } from '../web/authors.mjs';
import { compareVersions } from '../web/download.mjs';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

/** The repository's files: tracked, and new ones git does not ignore. */
export function repoFiles(root = ROOT) {
    const out = execFileSync('git', ['-C', root, 'ls-files', '--cached', '--others', '--exclude-standard', '-z'], { encoding: 'utf8' });
    return [...new Set(out.split('\0').filter(Boolean))].filter((f) => existsSync(join(root, f))).sort();
}

const TEXT = /\.(md|rs|toml|json|ya?ml|mjs|js|sh|py|txt|html|css)$|^(LICENSE-[A-Z]+|\.gitignore)$/;
export const isText = (file) => TEXT.test(file.split('/').pop() ?? file) || TEXT.test(file);

/** GitHub's anchor of a heading: lower case, punctuation dropped, spaces to dashes. */
export function anchorOf(heading) {
    return heading.trim().toLowerCase().replace(/[`*_]/g, '').replace(/[^\p{L}\p{N} -]/gu, '').replace(/ /g, '-');
}

/** The relative links of a Markdown text that lead nowhere, as `target` strings. */
export function brokenLinks(file, text, exists = (p) => existsSync(join(ROOT, p)), headingsOf = (p) => headings(readFileSync(join(ROOT, p), 'utf8'))) {
    const broken = [];
    const prose = text.replace(/```[\s\S]*?```/g, '');
    for (const m of prose.matchAll(/\]\(([^)\s]+)\)/g)) {
        const target = m[1];
        if (/^[a-z][a-z0-9+.-]*:/i.test(target)) continue; // https:, mailto: are not followed
        const [path, fragment] = target.split('#');
        const at = path === '' ? file : normalize(join(dirname(file), path));
        if (at.startsWith('..') || !exists(at)) { broken.push(target); continue; }
        if (fragment && at.endsWith('.md') && !headingsOf(at).includes(fragment)) broken.push(target);
    }
    return broken;
}

export const headings = (text) => [...text.replace(/```[\s\S]*?```/g, '').matchAll(/^#{1,6} (.+)$/gm)].map((m) => anchorOf(m[1]));

/** Names the kit must not carry: it is a neutral tool. */
export const NAMES = /\blocker\b/i;
/** The one file that may name the authors' project, for the site alone (the owner's decision of
 * 2026-12-13): web/authors.mjs, from which the site writes one line under every page's footer and the
 * section "Who we are" of its page for custodians. It may name the project only in its spellings
 * (the project, its wallet, its offline signer), each whole, never the first word alone; the app,
 * the crates, the command line and the documentation name none of it, but for the offline signer
 * among the kit's signers (SIGNER_NAMES, below). */
export const AUTHORS_FILE = 'web/authors.mjs';
export { ALLOWED_NAMES as AUTHORS_NAMES } from '../web/authors.mjs';
/** The one product of the kit's authors any file of the kit may name, and only as one of the signers
 * the kit prepares its transactions for, beside the others (the owner's decision of 2026-12-14): the
 * offline signer, by its name and by its name on the command line, each whole, in this spelling (the
 * two words of its name may be cut by the end of a line, as Markdown wraps them). The first word
 * alone, the project and its wallet stay out of every file but web/authors.mjs. */
export const SIGNER_NAMES = /\bLocker\s+Vault\b|\blocker-vault\b/g;
/** Whether a file names a product of the kit's authors where it must not. */
export function namesProduct(file, text) {
    const signers = text.replace(SIGNER_NAMES, '');
    const rest = file === AUTHORS_FILE ? ALLOWED_NAMES.reduce((t, n) => t.split(n).join(''), signers) : signers;
    return NAMES.test(rest) || NAMES.test(file);
}
/** No em dash and no emoji anywhere. */
export const TYPOGRAPHY = new RegExp(`${String.fromCodePoint(0x2014)}|\\p{Extended_Pictographic}`, 'u');
/** The documents written for the people who check their addresses. */
export const PEOPLE_DOCS = (file) =>
    ['docs/GUIDE.md', 'docs/MIGRATING.md', 'docs/CUSTODY.md', 'docs/INTEGRATING.md', 'docs/API.md', 'SECURITY.md', 'CONTRIBUTING.md'].includes(file) ||
    file.startsWith('.github/');
/** What those documents never claim: a protection against an attacker of the future, or a future-proof state. */
export const CLAIMS = /post[- ]?quant|quantum-(safe|proof|resistant)|future-proof/i;
/** The Markdown files a reader of the repository meets: every one but the notes of the proofs of concept. */
export const PUBLIC_DOCS = (file) => file.endsWith('.md') && !file.startsWith('pocs/');
/** The names of the authors' internal work units (lot M2g, M4d, POC-K4): they mean nothing to a reader. */
export const LOT_NAMES = /\blots? [A-Z]\d|\b[MPKWLE]\d[a-h]?\b|\bPOC-K\d\b/;

/** The kit's version, as the workspace declares it (`[workspace.package]` of Cargo.toml), or null. */
export function kitVersion(cargoToml) {
    const section = cargoToml.split(/^\[/m).find((s) => s.startsWith('workspace.package]'));
    const m = section && section.match(/^version = "([^"]+)"$/m);
    return m ? m[1] : null;
}

/** Where the kit states its version `v`, each with the test its text must pass. */
export const VERSION_STATED = (v) => [
    ['desktop/src-tauri/Cargo.toml', (t) => t.includes(`\nversion = "${v}"\n`)],
    ['README.md', (t) => t.includes(`Status: version ${v},`)],
    ['docs/API-STABILITY.md', (t) => t.includes(`The kit is version ${v}.`)],
    ['THREAT-MODEL.md', (t) => t.includes(`Version covered: ${v},`)],
    ['CHANGELOG.md', (t) => changelogVersion(t) === v],
    [`docs/release-notes-${v}.md`, (t) => t.startsWith(`# btc-migration-kit ${v}\n`)],
    ['wasm/package.json', (t) => jsonOf(t)?.version === v],
];

/** The changelog's first released entry: the first `## X`, after a section Unreleased that may come first; null if out of order. */
export function changelogVersion(text) {
    const entries = [...text.matchAll(/^## (\S+)/gm)].map((m) => m[1]);
    if (entries.indexOf('Unreleased') > 0) return null;
    return entries.find((e) => e !== 'Unreleased') ?? null;
}

const jsonOf = (text) => {
    try {
        return JSON.parse(text);
    } catch {
        return null;
    }
};

/**
 * The faults of the version: no version declared, a document missing or stating another version,
 * and, for a release, a development version of it left in a text outside pocs/.
 */
export function versionFindings(files, read, version) {
    if (!version) return ['version: Cargo.toml declares no version in [workspace.package]'];
    const out = [];
    for (const [file, states] of VERSION_STATED(version)) {
        if (!files.includes(file)) out.push(`version: ${file} is missing`);
        else if (!states(read(file))) out.push(`version: ${file} does not state ${version}`);
    }
    if (!version.includes('-')) {
        const dev = new RegExp(`${version.replace(/\./g, '\\.')}-(dev|alpha|beta|rc)\\b`);
        for (const file of files) {
            if (file.startsWith('pocs/') || !isText(file)) continue;
            const m = read(file).match(dev);
            if (m) out.push(`version: ${file} names ${m[0]}, a development version of the release ${version}`);
        }
    }
    return out;
}

/** The repository's tags, as git lists them; with `args`, those `git tag` gives for them. */
export const releaseTags = (root = ROOT, ...args) => execFileSync('git', ['-C', root, 'tag', '--list', ...args], { encoding: 'utf8' }).split('\n').filter(Boolean);

/** The tags of the commit checked out. */
export const tagsAtHead = (root = ROOT) => releaseTags(root, '--points-at', 'HEAD');

/**
 * The release whose published records (scripts/audit3-data/) the repository is held to, as a tag
 * `vX.Y.Z`: the repository's own version once its tag exists on an earlier commit, so that a release
 * tagged and not recorded again is a fault. While that version is being prepared (no tag of it yet),
 * and on the commit its tag names, which was written before anything of it could be published, the
 * release tagged before it. Null when the repository states a version that has no tag and is not
 * after every release tagged, or that no release comes before.
 */
export function releaseHeld(version, tags, atHead = []) {
    const releases = tags.filter((t) => /^v\d+\.\d+\.\d+$/.test(t)).map((t) => t.slice(1)).sort(compareVersions);
    const tagged = releases.includes(version);
    if (tagged && !atHead.includes(`v${version}`)) return `v${version}`;
    if (!tagged && releases.some((r) => compareVersions(r, version) > 0)) return null;
    const before = releases.filter((r) => compareVersions(r, version) < 0).at(-1);
    return before === undefined ? null : `v${before}`;
}

/**
 * The release the record of the site (scripts/audit3-data/site.json) is of, the records being held to
 * `release` (a tag `vX.Y.Z`), `holds(tag)` saying whether the commit the site was deployed from holds
 * that tag: 'release' once it holds the release's tag; 'previous' while it holds only the release
 * tagged before, the site deploying only once main's CI is green on a commit past the tag (0.1.5's tag
 * had a red CI, 2026-12-16); null for an older site, or none before the first release. Only a site
 * of the release must serve the release's module (scripts/audit3-published.test.mjs).
 */
export function siteRecordHeld(release, tags, holds) {
    if (holds(release)) return 'release';
    const releases = tags.filter((t) => /^v\d+\.\d+\.\d+$/.test(t)).map((t) => t.slice(1)).sort(compareVersions);
    const before = releases.filter((r) => compareVersions(r, release.slice(1)) < 0).at(-1);
    return before !== undefined && holds(`v${before}`) ? 'previous' : null;
}

/** A field left for the maintainer: nothing of it may remain once the repository is opened. */
export const PLACEHOLDER = /TO BE FILLED/;

/** The actions a workflow uses that are not pinned to a commit (40 hex digits): a tag can be moved, a commit cannot. */
export function unpinnedActions(text) {
    return [...text.matchAll(/^\s*(?:-\s+)?uses:\s*(\S+)/gm)].map((m) => m[1]).filter((ref) => !/@[0-9a-f]{40}$/.test(ref));
}

/**
 * The downloads a workflow runs without checking a SHA-256: a curl piped into another program, or a file a
 * curl writes that no later `shasum -a 256 -c` names. Each is given by its URL.
 */
export function uncheckedDownloads(text) {
    const lines = text.split('\n');
    const out = [];
    lines.forEach((line, i) => {
        if (!/\bcurl\b/.test(line)) return;
        const url = /https?:\/\/\S+/.exec(line)?.[0] ?? line.trim();
        const file = /\s-o\s+("?)([^\s"]+)\1/.exec(line)?.[2];
        const piped = /\|\s*(tar|sh|bash|zsh|python3?|node)\b/.test(line);
        const checked = !piped && file !== undefined && lines.slice(i + 1).some((l) => /shasum -a 256 -c/.test(l) && l.includes(file));
        if (!checked) out.push(url);
    });
    return out;
}

/** A test's name that starts with its class. */
export const FAMILY = /^(passing|breaking|neutral|inverse|derived)_/;

/** The Rust tests of `text` whose name does not start with its class: `#[test]`, other attributes, then `fn name`. */
export function unnamedTests(text) {
    const out = [];
    for (const m of text.matchAll(/#\[(?:tokio::)?test\][\s\S]*?\bfn\s+([A-Za-z0-9_]+)/g)) if (!FAMILY.test(m[1])) out.push(m[1]);
    return out;
}

/** The steps scripts/ci.sh declares. */
export function ciSteps(root = ROOT) {
    const m = /^STEPS=\(([^)]*)\)$/m.exec(readFileSync(join(root, 'scripts', 'ci.sh'), 'utf8'));
    return m ? m[1].trim().split(/\s+/) : [];
}

/** The workflows of the CI: ci, which the site waits for (pages.yml), and desktop, which it does not. */
export const CI_WORKFLOWS = ['ci.yml', 'desktop.yml'];

/**
 * The steps the workflow runs: each `scripts/ci.sh X`, and the matrix lists of the jobs that run the
 * step their matrix names, which reaches the script as the variable MATRIX_STEP (BMK-SURF-05).
 */
export function workflowSteps(text) {
    const steps = [...text.matchAll(/^\s*- run: scripts\/ci\.sh ([a-z]+)\s*$/gm)].map((m) => m[1]);
    const runsTheMatrixStep = /scripts\/ci\.sh "\$\{MATRIX_STEP\}"/.test(text) && /^\s*MATRIX_STEP: \$\{\{ matrix\.step \}\}\s*$/m.test(text);
    if (runsTheMatrixStep) {
        for (const m of text.matchAll(/step: \[([^\]]*)\]/g)) steps.push(...m[1].split(',').map((s) => s.trim()));
    }
    return [...new Set(steps)].sort();
}

/** The repository on GitHub, where the links of a README shown by crates.io or npm lead. */
export const REPOSITORY = 'https://github.com/btcmigrationkit/btc-migration-kit';

/** The links of a Markdown text into the repository on GitHub (`.../blob/main/PATH#FRAGMENT`) that lead nowhere. */
export function brokenRepositoryLinks(text, exists = (p) => existsSync(join(ROOT, p)), headingsOf = (p) => headings(readFileSync(join(ROOT, p), 'utf8'))) {
    const out = [];
    const prose = text.replace(/```[\s\S]*?```/g, '');
    const own = new RegExp(`\\]\\((${REPOSITORY.replace(/[./]/g, '\\$&')}/(?:blob|tree)/main/([^)#\\s]+)(?:#([^)\\s]+))?)\\)`, 'g');
    for (const [, url, path, fragment] of prose.matchAll(own)) {
        if (!exists(path)) out.push(url);
        else if (fragment && path.endsWith('.md') && !headingsOf(path).includes(fragment)) out.push(url);
    }
    return out;
}

/**
 * A Cargo manifest as the checks read it: its `[package]` fields (raw TOML values), whether it says
 * `publish = true`, the kit's crates it uses (normal, dev and build dependencies), its `[lints.rust]`
 * and whether it takes the workspace's lints instead.
 */
export function manifestOf(text) {
    const sections = new Map([['', []]]);
    let section = '';
    for (const line of text.split('\n')) {
        const header = /^\[\[?([^\]]+)\]\]?\s*$/.exec(line);
        if (header) {
            section = header[1];
            if (!sections.has(section)) sections.set(section, []);
        } else sections.get(section).push(line);
    }
    const lines = (name) => sections.get(name) ?? [];
    const pkg = lines('package').join('\n');
    const field = (key) => new RegExp(`^${key.replace(/\./g, '\\.')} = (.+)$`, 'm').exec(pkg)?.[1].trim() ?? null;
    const uses = new Set();
    for (const s of ['dependencies', 'dev-dependencies', 'build-dependencies']) {
        for (const line of lines(s)) {
            const m = /^(bmk-[a-z]+)(?:\.workspace)?\s*=/.exec(line);
            if (m) uses.add(m[1]);
        }
    }
    const lintsOf = (name) => Object.fromEntries(lines(name).map((l) => /^([a-z_]+) = "([a-z]+)"/.exec(l)).filter(Boolean).map((m) => [m[1], m[2]]));
    return {
        name: field('name')?.replace(/"/g, '') ?? null,
        field,
        published: field('publish') === 'true',
        uses: [...uses].sort(),
        lints: lintsOf('lints.rust'),
        workspaceLints: lintsOf('workspace.lints.rust'),
        inheritsLints: lines('lints').some((l) => /^workspace = true/.test(l)),
    };
}

/** What docs/PUBLISHING.md says: crate by crate whether it is published, the order, and the commands. */
export function publishingPlan(text) {
    return {
        table: new Map([...text.matchAll(/^\| `(bmk-[a-z]+)` \| (yes|no) \|/gm)].map((m) => [m[1], m[2] === 'yes'])),
        order: [...text.matchAll(/^\d+\. `(bmk-[a-z]+)`/gm)].map((m) => m[1]),
        commands: [...text.matchAll(/^cargo publish --locked -p (bmk-[a-z]+)$/gm)].map((m) => m[1]),
    };
}

/** Words of the authors' own work that a reader of the published documentation cannot follow. */
export const INTERNAL_REFERENCES = /study of \d{4}-\d{2}-\d{2}|\bmilestone \d/;

/**
 * The faults of the publication: `files` the repository's files, `read` a file's text. Every crate is
 * published or internal as docs/PUBLISHING.md says; the order and the commands name the published
 * crates, each after the crates it uses; a published crate has its metadata, README and licences,
 * documents its public items, keeps the workspace's lints, uses only published crates, and its
 * documentation (description, `//!` and `///` lines) names no internal work unit.
 */
export function publishFindings(files, read) {
    const out = [];
    const crates = files.filter((f) => /^crates\/[^/]+\/Cargo\.toml$/.test(f)).map((f) => ({ dir: dirname(f), ...manifestOf(read(f)) }));
    const published = crates.filter((c) => c.published).map((c) => c.name).sort();
    if (!files.includes('docs/PUBLISHING.md')) return ['publish: docs/PUBLISHING.md is missing'];
    const plan = publishingPlan(read('docs/PUBLISHING.md'));
    for (const c of crates) {
        if (!plan.table.has(c.name)) out.push(`publish: docs/PUBLISHING.md does not say whether ${c.name} is published`);
        else if (plan.table.get(c.name) !== c.published) out.push(`publish: ${c.dir}/Cargo.toml ${c.published ? 'publishes' : 'does not publish'} ${c.name}, docs/PUBLISHING.md says otherwise`);
    }
    for (const name of plan.table.keys()) if (!crates.some((c) => c.name === name)) out.push(`publish: docs/PUBLISHING.md names ${name}, which is not a crate of crates/`);
    if (plan.order.join() !== plan.commands.join()) out.push(`publish: docs/PUBLISHING.md orders ${plan.order.join(', ')} but its commands publish ${plan.commands.join(', ')}`);
    if ([...plan.order].sort().join() !== published.join()) out.push(`publish: docs/PUBLISHING.md orders ${plan.order.join(', ')}; the crates that say publish = true are ${published.join(', ')}`);
    plan.order.forEach((name, i) => {
        for (const dep of crates.find((c) => c.name === name)?.uses ?? []) {
            if (!plan.order.slice(0, i).includes(dep)) out.push(`publish: docs/PUBLISHING.md publishes ${name} before ${dep}, which it uses`);
        }
    });
    const workspaceLints = manifestOf(read('Cargo.toml')).workspaceLints;
    for (const c of crates.filter((x) => x.published)) {
        const at = `${c.dir}/Cargo.toml`;
        for (const dep of c.uses) if (!published.includes(dep)) out.push(`publish: ${c.name} uses ${dep}, which is not published`);
        const expected = { documentation: `"https://docs.rs/${c.name}"`, readme: '"README.md"', 'license.workspace': 'true', 'repository.workspace': 'true', 'homepage.workspace': 'true' };
        for (const [key, value] of Object.entries(expected)) if (c.field(key) !== value) out.push(`publish: ${at} needs ${key} = ${value}`);
        const description = c.field('description') ?? '';
        if (description.length < 20) out.push(`publish: ${at} has no description`);
        if (LOT_NAMES.test(description) || INTERNAL_REFERENCES.test(description)) out.push(`publish: the description of ${c.name} names an internal work unit`);
        for (const key of ['keywords', 'categories']) {
            const n = [...(c.field(key) ?? '').matchAll(/"[^"]+"/g)].length;
            if (n < 1 || n > 5) out.push(`publish: ${at} needs 1 to 5 ${key}, not ${n}`);
        }
        const include = c.field('include') ?? '';
        for (const path of ['/src', '/README.md', '/LICENSE-MIT', '/LICENSE-APACHE']) if (!include.includes(`"${path}"`)) out.push(`publish: ${at} does not include ${path}`);
        for (const file of ['README.md', 'LICENSE-MIT', 'LICENSE-APACHE']) if (!files.includes(`${c.dir}/${file}`)) out.push(`publish: ${c.dir}/${file} is missing`);
        for (const licence of ['LICENSE-MIT', 'LICENSE-APACHE']) {
            if (files.includes(`${c.dir}/${licence}`) && read(`${c.dir}/${licence}`) !== read(licence)) out.push(`publish: ${c.dir}/${licence} is not the repository's`);
        }
        if (c.inheritsLints || !['warn', 'deny', 'forbid'].includes(c.lints.missing_docs)) out.push(`publish: ${at} does not warn on missing_docs ([lints.rust])`);
        for (const [lint, level] of Object.entries(workspaceLints)) if (c.lints[lint] !== level) out.push(`publish: ${at} drops the workspace's lint ${lint} = "${level}"`);
        for (const file of files.filter((f) => f.startsWith(`${c.dir}/src/`) && f.endsWith('.rs'))) {
            const docs = read(file).split('\n').filter((l) => /^\s*\/\/[/!]/.test(l)).join('\n');
            const m = docs.match(LOT_NAMES) ?? docs.match(INTERNAL_REFERENCES);
            if (m) out.push(`publish: ${file} names an internal work unit in its documentation (${m[0]})`);
        }
    }
    return out;
}

/** What crates.io takes as a keyword: ASCII, a letter first, then letters, digits, `_`, `-` or `+`, at most 20 characters; lower case here, as people search. */
export const CRATES_KEYWORD = /^[a-z][a-z0-9_+-]{0,19}$/;
/** What npm finds a package by: lower case words joined by `-`. */
export const NPM_KEYWORD = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
/** The term people search the kit by: every package whose description names BIP 362 carries it. */
export const SEARCH_TERM = 'bip362';

/**
 * The faults of the words the registries find the packages by: each published crate's keywords as
 * crates.io takes them, without repeats or a claim, and `bip362` on each crate whose description
 * names BIP 362; the same for the keywords of the npm package wasm/package.json.
 */
export function keywordFindings(files, read) {
    const out = [];
    const check = (where, keywords, description, shape) => {
        for (const k of keywords) {
            if (!shape.test(k)) out.push(`keywords: ${where} has the keyword "${k}", which its registry does not find as written`);
            if (CLAIMS.test(k)) out.push(`keywords: ${where} has the keyword "${k}", a protection the levels do not give`);
        }
        const repeated = keywords.filter((k, i) => keywords.indexOf(k) !== i);
        if (repeated.length > 0) out.push(`keywords: ${where} repeats ${[...new Set(repeated)].join(', ')}`);
        if (/BIP 362/.test(description) && !keywords.includes(SEARCH_TERM)) out.push(`keywords: ${where} names BIP 362 but not the keyword ${SEARCH_TERM}`);
    };
    for (const f of files.filter((x) => /^crates\/[^/]+\/Cargo\.toml$/.test(x))) {
        const c = manifestOf(read(f));
        if (!c.published) continue;
        const keywords = [...(c.field('keywords') ?? '').matchAll(/"([^"]*)"/g)].map((m) => m[1]);
        check(f, keywords, c.field('description') ?? '', CRATES_KEYWORD);
    }
    if (files.includes('wasm/package.json')) {
        const pkg = JSON.parse(read('wasm/package.json'));
        check('wasm/package.json', pkg.keywords ?? [], pkg.description ?? '', NPM_KEYWORD);
    }
    return out;
}

/** The kit's name, as people search it and as the site, the window and the installer write it. */
export const BRAND = 'BTC Migration Kit';
/** The other ways a description might name the kit, once BRAND is taken out: the repository's name, "the migration kit", the name in another case. */
export const OTHER_NAMES = /btc[- ]?migration[- ]?kit|migration[- ]kit/i;
/** The packages whose description a registry, a package manager or a store shows: every crate, the window and the npm package. */
export const DESCRIBED = (files) => [...files.filter((f) => /^crates\/[^/]+\/Cargo\.toml$/.test(f)), 'desktop/src-tauri/Cargo.toml', 'wasm/package.json'].filter((f) => files.includes(f));

/**
 * The faults of the kit's name in the descriptions: each crate's (published or not), the window's
 * and the npm package's names the kit BRAND, written so, and no other way ("btc-migration-kit",
 * "the migration kit", "BTC migration kit").
 */
export function brandFindings(files, read) {
    const out = [];
    for (const f of DESCRIBED(files)) {
        const text = read(f);
        let description;
        if (f.endsWith('.json')) {
            try {
                description = JSON.parse(text).description ?? '';
            } catch {
                out.push(`brand: ${f} cannot be read as JSON`);
                continue;
            }
        } else {
            // A TOML basic string is read as JSON reads a string; any other form, as it is written.
            const raw = manifestOf(text).field('description') ?? '';
            description = /^"(?:[^"\\]|\\.)*"$/.test(raw) ? JSON.parse(raw) : raw;
        }
        if (!description.includes(BRAND)) out.push(`brand: the description of ${f} does not name ${BRAND}`);
        const other = description.replaceAll(BRAND, '').match(OTHER_NAMES);
        if (other) out.push(`brand: the description of ${f} names the kit "${other[0]}", not ${BRAND}`);
    }
    return out;
}

/**
 * The faults of the version the kit's crates are pinned at: each `bmk-*` dependency that states a
 * version, in the workspace's Cargo.toml and in any crate's or the window's, states the workspace's
 * own, so that a crate published uses the crates of its release and no other (Cargo takes 0.1.4
 * for ^0.1.4 and would build 0.1.5 against an older published crate).
 */
export function pinFindings(files, read, version) {
    const out = [];
    if (!version) return out;
    for (const f of ['Cargo.toml', 'desktop/src-tauri/Cargo.toml', ...files.filter((x) => /^crates\/[^/]+\/Cargo\.toml$/.test(x))]) {
        if (!files.includes(f)) continue;
        for (const m of read(f).matchAll(/^(bmk-[a-z]+)\s*=\s*\{[^}\n]*\bversion\s*=\s*"([^"]+)"/gm)) {
            if (m[2] !== version) out.push(`version: ${f} pins ${m[1]} at ${m[2]}, not the kit's ${version}`);
        }
    }
    return out;
}

/** The checks a CI workflow shows on GitHub, by name: each step of the matrix of scripts/ci.sh,
 * each runner of a job played on several, and every other job by its id. */
export function ciCheckNames(workflow) {
    const jobs = workflow.slice(workflow.indexOf('\njobs:\n') + '\njobs:\n'.length).split(/^ {2}(?=[a-z]+:$)/m).filter((block) => /^[a-z]+:\n/.test(block));
    return jobs.flatMap((block) => {
        const id = block.slice(0, block.indexOf(':'));
        const steps = /^ {8}step: \[([^\]]*)\]/m.exec(block);
        if (steps) return steps[1].split(',').map((s) => s.trim());
        const runners = /^ {8}os: \[([^\]]*)\]/m.exec(block);
        return runners ? runners[1].split(',').map((os) => `${id} (${os.trim()})`) : [id];
    }).sort();
}

/** The faults of the README as a reader meets it, `workflow` the CI's: one text, or one for each of CI_WORKFLOWS. */
export function readmeFindings(text, workflow, exists = (p) => existsSync(join(ROOT, p))) {
    const out = [];
    const badges = [...text.matchAll(/img\.shields\.io\/github\/check-runs\/[^?)]+\?nameFilter=([^&)]+)/g)].map((m) => decodeURIComponent(m[1]));
    const checks = [workflow].flat().flatMap(ciCheckNames).sort();
    for (const c of checks) if (!badges.includes(c)) out.push(`readme: no badge for the CI check ${c}`);
    for (const b of badges) if (!checks.includes(b)) out.push(`readme: a badge for ${b}, which the CI does not run`);
    const prose = text.replace(/```[\s\S]*?```/g, '');
    const sections = [...prose.matchAll(/^#{2,3} (.+)$/gm)].map((m) => anchorOf(m[1])).filter((a) => a !== 'contents');
    const contents = prose.split(/^## /m).find((part) => part.startsWith('Contents\n')) ?? '';
    const listed = [...contents.matchAll(/\]\(#([^)]+)\)/g)].map((m) => m[1]);
    for (const a of sections) if (!listed.includes(a)) out.push(`readme: the contents do not list #${a}`);
    for (const a of listed) if (!sections.includes(a)) out.push(`readme: the contents list #${a}, which is no section`);
    const top = `[Back to top](#${anchorOf(/^# (.+)$/m.exec(prose)?.[1] ?? '')})`;
    for (const part of prose.split(/^(?=## )/m).slice(1)) {
        const title = part.slice(3, part.indexOf('\n'));
        if (title !== 'Contents' && !part.trimEnd().endsWith(top)) out.push(`readme: the section ${title} does not end with the way back to the top`);
    }
    const lines = text.split('\n');
    let open = -1;
    lines.forEach((line, i) => {
        if (!line.trimStart().startsWith('```')) return;
        if (open < 0) {
            open = i;
            return;
        }
        // A command written over several lines, each but the last ending with a backslash, is one.
        const commands = lines.slice(open + 1, i).filter((l) => l.trim() && !l.trimEnd().endsWith('\\')).length;
        if (commands !== 1) out.push(`readme: the block at line ${open + 1} holds ${commands} commands, not one`);
        const before = lines.slice(0, open).findLast((l) => l.trim()) ?? '#';
        if (before.startsWith('#') || before.startsWith('```')) out.push(`readme: the block at line ${open + 1} has no line that says what it does`);
        open = -1;
    });
    for (const m of prose.matchAll(/<img [^>]*src="([^"]+)"|!\[[^\]]*\]\(([^)\s]+)\)/g)) {
        const picture = m[1] ?? m[2];
        if (!/^https?:/.test(picture) && !exists(picture)) out.push(`readme: the picture ${picture} is not in the repository`);
    }
    return out;
}

/** The `[advisories]` table of a cargo-deny configuration (deny.toml), as its lines up to the next table. */
export function advisoriesTable(denyToml) {
    const start = denyToml.indexOf('[advisories]');
    if (start < 0) {
        throw new Error('the cargo-deny configuration has no [advisories] table');
    }
    const nextTable = denyToml.indexOf('\n[', start + 1);
    if (nextTable < 0) {
        return denyToml.slice(start);
    }
    return denyToml.slice(start, nextTable);
}

/** An entry of `ignore` in a deny.toml: `{ id = "RUSTSEC-...", reason = "..." }`, its reason optional. */
const IGNORED_ADVISORY = /\{\s*id\s*=\s*"([^"]+)"(?:\s*,\s*reason\s*=\s*"([^"]*)")?\s*\}/g;

/** The advisories a deny.toml sets aside: `{ id, reason }` for each entry of its `ignore` list, the reason '' when none is given. */
export function ignoredAdvisories(denyToml) {
    const table = advisoriesTable(denyToml);
    const entries = [...table.matchAll(IGNORED_ADVISORY)];
    return entries.map((entry) => ({ id: entry[1], reason: entry[2] ?? '' }));
}

/** Whether a deny.toml has an `ignore` list at all, whatever form its entries take. */
export function setsAdvisoriesAside(denyToml) {
    return /^\s*ignore\s*=/m.test(advisoriesTable(denyToml));
}

/** The versions of a crate a Cargo.lock holds. */
export function lockedVersions(cargoLock, crateName) {
    const packageEntry = new RegExp(`\\[\\[package\\]\\]\\nname = "${crateName}"\\nversion = "([^"]+)"`, 'g');
    return [...cargoLock.matchAll(packageEntry)].map((entry) => entry[1]);
}

/**
 * The advisories the window's deny.toml accepts (BMK-SURF-09), each with the crate it is of: both come
 * with Tauri's GTK 3 stack on Linux, which the window cannot replace. The kit's own graph accepts none.
 */
export const WINDOW_ACCEPTED_ADVISORIES = { 'RUSTSEC-2024-0370': 'proc-macro-error', 'RUSTSEC-2024-0429': 'glib' };

/** The shortest reason an accepted advisory may give: a sentence on why it does not reach the program, not a word. */
export const MIN_ADVISORY_REASON_CHARS = 40;

/**
 * What is wrong with the advisories the two cargo-deny configurations set aside, one sentence each: the
 * kit's graph sets none aside; the window's sets aside exactly WINDOW_ACCEPTED_ADVISORIES, each with its
 * reason, each of a crate the window's lock holds.
 */
export function advisoryFindings(kitDenyToml, windowDenyToml, windowCargoLock) {
    const found = [];
    if (setsAdvisoriesAside(kitDenyToml)) {
        found.push('deny.toml: the kit\'s graph sets an advisory aside');
    }
    const accepted = ignoredAdvisories(windowDenyToml);
    const acceptedIds = accepted.map((advisory) => advisory.id).sort();
    const expectedIds = Object.keys(WINDOW_ACCEPTED_ADVISORIES).sort();
    if (acceptedIds.join(' ') !== expectedIds.join(' ')) {
        const acceptedList = acceptedIds.length === 0 ? 'nothing' : acceptedIds.join(', ');
        found.push(`desktop/src-tauri/deny.toml: accepts ${acceptedList}, not ${expectedIds.join(', ')}`);
    }
    for (const advisory of accepted) {
        if (advisory.reason.length < MIN_ADVISORY_REASON_CHARS) {
            found.push(`desktop/src-tauri/deny.toml: ${advisory.id} is accepted without a reason`);
        }
        const crateName = WINDOW_ACCEPTED_ADVISORIES[advisory.id];
        if (crateName !== undefined && lockedVersions(windowCargoLock, crateName).length === 0) {
            found.push(`desktop/src-tauri/deny.toml: ${advisory.id} is of ${crateName}, which the window's lock no longer holds`);
        }
    }
    return found;
}

/** Every finding of the checks, one sentence each. */
export function findings(root = ROOT) {
    const out = [];
    const files = repoFiles(root);
    for (const file of files) {
        if (!isText(file)) continue;
        const text = readFileSync(join(root, file), 'utf8');
        if (file.endsWith('.md')) for (const t of brokenLinks(file, text)) out.push(`links: ${file} links to ${t}, which is not in the repository`);
        if (file.endsWith('.md')) for (const t of brokenRepositoryLinks(text)) out.push(`links: ${file} links to ${t}, which is not in the repository`);
        if (namesProduct(file, text)) out.push(`neutral: ${file} names a product of the kit's authors`);
        if (TYPOGRAPHY.test(text)) out.push(`texts: ${file} holds an em dash or an emoji`);
        if ((PEOPLE_DOCS(file) || PUBLIC_DOCS(file)) && CLAIMS.test(text)) out.push(`texts: ${file} claims a protection the levels do not give`);
        if (PUBLIC_DOCS(file) && LOT_NAMES.test(text)) out.push(`texts: ${file} names an internal work unit (${text.match(LOT_NAMES)[0]})`);
        if (PLACEHOLDER.test(text) && file !== 'scripts/repo-checks.mjs' && file !== 'scripts/repo-checks.test.mjs') out.push(`open: ${file} holds a field to fill before the repository is opened`);
        if (file.startsWith('.github/workflows/')) for (const ref of unpinnedActions(text)) out.push(`ci: ${file} uses ${ref}, which is not pinned to a commit`);
        if (file.startsWith('.github/workflows/')) for (const url of uncheckedDownloads(text)) out.push(`ci: ${file} downloads ${url} without checking its SHA-256`);
        if (file.endsWith('.rs')) for (const name of unnamedTests(text)) out.push(`tests: ${file} has the test ${name}, whose name does not start with its class`);
    }
    const script = ciSteps(root);
    const workflows = CI_WORKFLOWS.map((f) => readFileSync(join(root, '.github', 'workflows', f), 'utf8'));
    const workflow = [...new Set(workflows.flatMap(workflowSteps))].sort();
    for (const s of script) if (!workflow.includes(s)) out.push(`ci: the workflow does not run the step ${s} of scripts/ci.sh`);
    for (const s of workflow) if (!script.includes(s)) out.push(`ci: the workflow runs ${s}, which scripts/ci.sh does not declare`);
    out.push(...versionFindings(files, (f) => readFileSync(join(root, f), 'utf8'), kitVersion(readFileSync(join(root, 'Cargo.toml'), 'utf8'))));
    out.push(...publishFindings(files, (f) => readFileSync(join(root, f), 'utf8')));
    out.push(...keywordFindings(files, (f) => readFileSync(join(root, f), 'utf8')));
    out.push(...brandFindings(files, (f) => readFileSync(join(root, f), 'utf8')));
    out.push(...pinFindings(files, (f) => readFileSync(join(root, f), 'utf8'), kitVersion(readFileSync(join(root, 'Cargo.toml'), 'utf8'))));
    out.push(...readmeFindings(readFileSync(join(root, 'README.md'), 'utf8'), workflows, (p) => existsSync(join(root, p))));
    return out;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const found = findings();
    for (const f of found) console.error(`repo-checks: ${f}`);
    if (found.length === 0) console.log(`repo-checks: ${repoFiles().length} files, links, names, texts, test names, the CI's steps, version ${kitVersion(readFileSync(join(ROOT, 'Cargo.toml'), 'utf8'))}, the pins of the kit's crates, the kit's name in every description and the publication all hold`);
    process.exit(found.length === 0 ? 0 : 1);
}

export { relative };
