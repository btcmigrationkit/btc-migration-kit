// Checks of the repository itself, before it is opened to the public (scripts/ci.sh, step `repo`):
//
//   links     every relative link of every Markdown file leads to a file of the repository (and, with a
//             #fragment into a Markdown file, to one of its headings);
//   neutral   the kit names no product or company of its authors: it is a neutral tool;
//   texts     no em dash and no emoji in any text file; the documents written for people who check
//             their addresses (the guide, SECURITY, CONTRIBUTING, the templates) and every Markdown
//             file a reader meets (all but the proofs of concept's notes in pocs/) say what the chain
//             shows and claim no protection against an attacker of the future; those Markdown files
//             name none of the authors' internal work units (lot M2g, M4d, POC-K4);
//   ci        .github/workflows/ci.yml runs exactly the steps of scripts/ci.sh, each one, and no other;
//   version   the documents that state the kit's version (the README, the threat model, the API
//             stability page, the changelog's first released entry, the release notes, the window's
//             Cargo.toml) state the workspace's, and a release leaves no development version of
//             itself in a text (the notes of pocs/ keep their history);
//   tests     every Rust test (`#[test]`, in the crates, the window, the fuzz targets and the proofs of
//             concept) is named by its class: passing_, breaking_, neutral_, inverse_ or derived_.
//
//   node scripts/repo-checks.mjs      every check, one line per finding (exit 1 if any)
//
// Read: the files git tracks, and the new files git does not ignore. Never the build output.

import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, normalize, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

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
    // The first released entry: an `## Unreleased` section may sit above it, for the changes since.
    ['CHANGELOG.md', (t) => t.match(/^## (?!Unreleased\b)(\S+)/m)?.[1] === v],
    [`docs/release-notes-${v}.md`, (t) => t.startsWith(`# btc-migration-kit ${v}\n`)],
];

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

/** The steps scripts/ci.sh declares. */
/** A test's name that starts with its class. */
export const FAMILY = /^(passing|breaking|neutral|inverse|derived)_/;

/** The Rust tests of `text` whose name does not start with its class: `#[test]`, other attributes, then `fn name`. */
export function unnamedTests(text) {
    const out = [];
    for (const m of text.matchAll(/#\[(?:tokio::)?test\][\s\S]*?\bfn\s+([A-Za-z0-9_]+)/g)) if (!FAMILY.test(m[1])) out.push(m[1]);
    return out;
}

export function ciSteps(root = ROOT) {
    const m = /^STEPS=\(([^)]*)\)$/m.exec(readFileSync(join(root, 'scripts', 'ci.sh'), 'utf8'));
    return m ? m[1].trim().split(/\s+/) : [];
}

/** The steps the workflow runs: each `scripts/ci.sh X`, and the matrix lists of the jobs that run `${{ matrix.step }}`. */
export function workflowSteps(text) {
    const steps = [...text.matchAll(/^\s*- run: scripts\/ci\.sh ([a-z]+)\s*$/gm)].map((m) => m[1]);
    if (/scripts\/ci\.sh \$\{\{ matrix\.step \}\}/.test(text)) {
        for (const m of text.matchAll(/step: \[([^\]]*)\]/g)) steps.push(...m[1].split(',').map((s) => s.trim()));
    }
    return [...new Set(steps)].sort();
}

/** Every finding of the checks, one sentence each. */
export function findings(root = ROOT) {
    const out = [];
    const files = repoFiles(root);
    for (const file of files) {
        if (!isText(file)) continue;
        const text = readFileSync(join(root, file), 'utf8');
        if (file.endsWith('.md')) for (const t of brokenLinks(file, text)) out.push(`links: ${file} links to ${t}, which is not in the repository`);
        if (NAMES.test(text) || NAMES.test(file)) out.push(`neutral: ${file} names a product of the kit's authors`);
        if (TYPOGRAPHY.test(text)) out.push(`texts: ${file} holds an em dash or an emoji`);
        if ((PEOPLE_DOCS(file) || PUBLIC_DOCS(file)) && CLAIMS.test(text)) out.push(`texts: ${file} claims a protection the levels do not give`);
        if (PUBLIC_DOCS(file) && LOT_NAMES.test(text)) out.push(`texts: ${file} names an internal work unit (${text.match(LOT_NAMES)[0]})`);
        if (PLACEHOLDER.test(text) && file !== 'scripts/repo-checks.mjs' && file !== 'scripts/repo-checks.test.mjs') out.push(`open: ${file} holds a field to fill before the repository is opened`);
        if (file.startsWith('.github/workflows/')) for (const ref of unpinnedActions(text)) out.push(`ci: ${file} uses ${ref}, which is not pinned to a commit`);
        if (file.startsWith('.github/workflows/')) for (const url of uncheckedDownloads(text)) out.push(`ci: ${file} downloads ${url} without checking its SHA-256`);
        if (file.endsWith('.rs')) for (const name of unnamedTests(text)) out.push(`tests: ${file} has the test ${name}, whose name does not start with its class`);
    }
    const script = ciSteps(root);
    const workflow = workflowSteps(readFileSync(join(root, '.github', 'workflows', 'ci.yml'), 'utf8'));
    for (const s of script) if (!workflow.includes(s)) out.push(`ci: the workflow does not run the step ${s} of scripts/ci.sh`);
    for (const s of workflow) if (!script.includes(s)) out.push(`ci: the workflow runs ${s}, which scripts/ci.sh does not declare`);
    out.push(...versionFindings(files, (f) => readFileSync(join(root, f), 'utf8'), kitVersion(readFileSync(join(root, 'Cargo.toml'), 'utf8'))));
    return out;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const found = findings();
    for (const f of found) console.error(`repo-checks: ${f}`);
    if (found.length === 0) console.log(`repo-checks: ${repoFiles().length} files, links, names, texts, test names, the CI's steps and version ${kitVersion(readFileSync(join(ROOT, 'Cargo.toml'), 'utf8'))} all hold`);
    process.exit(found.length === 0 ? 0 : 1);
}

export { relative };
