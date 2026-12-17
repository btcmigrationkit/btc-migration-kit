// The documentation site, written from docs/: the tree of the repository that GitBook's site Git Sync
// reads (btcmigrationkit/docs), three spaces of one site, each space a folder read as one book.
//
//   gitbook-docs.yaml      the site: its title and its three spaces (schema https://api.gitbook.com/gitbook-docs.yaml)
//   README.md              what the repository is, for its page on GitHub (GitBook reads only the spaces)
//   guide/                 download, first launch, where a wallet shows its public data, the app step
//                          by step, the proof on the main network, what the levels mean, questions
//   command-line/          the guides of the command line, a tutorial, the reference of every command
//   developers/            the library, the local API, the file formats, building and releasing
//     README.md            each space's first page
//     SUMMARY.md           its table of contents, the titles taken from the pages
//     images/              the pictures its pages show
//
// docs/ stays the one source: its pages are written where SPACES puts them, their links rewritten for
// the tree. A link between two pages of one space stays relative. A link to a page of another space
// leads to that page in this repository on GitHub: GitBook follows no relative link across spaces, and
// a link by space ID needs the IDs GitBook gives the spaces once they exist. A link to any other file
// of this repository leads to that file on GitHub. A page of docs/ in no space, a link to nothing, a
// #fragment in a link to a page (GitBook's anchors are not GitHub's), a front matter that is not the
// subset of YAML this script can vouch for: each refuses the whole publication, and nothing is written.
//
//   node scripts/publish-docs.mjs --out DIR
//
// DIR is created, or must be empty but for .git, or hold an earlier tree of this script (its
// gitbook-docs.yaml): all of it but .git is then replaced. It may not be inside this repository. The
// same docs/ always give the same tree, byte for byte. Nothing is sent anywhere: pushing the tree to
// btcmigrationkit/docs is a separate step.

import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, posix, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
export const REPOSITORY = 'https://github.com/btcmigrationkit/btc-migration-kit';
export const SITE_TITLE = 'BTC Migration Kit';
export const SCHEMA = 'https://api.gitbook.com/gitbook-docs.yaml';

const page = (out, from) => ({ out, from });
const group = (title) => ({ group: title });
const link = (title, url) => ({ link: title, url });

/**
 * The three spaces: their key, title and path on the site, and their table of contents. Each page is
 * written at `out` in the space's folder from `from` in docs/; the first one is the space's README.md.
 */
export const SPACES = [
    {
        key: 'space-guide',
        title: 'Guide',
        path: 'guide',
        default: true,
        toc: [
            page('README.md', 'README.md'),
            page('install.md', 'guide/install.md'),
            page('find-your-public-data.md', 'guide/find-your-public-data.md'),
            page('migrate-a-wallet.md', 'guide/migrate-a-wallet.md'),
            page('mainnet-proof.md', 'guide/mainnet-proof.md'),
            page('mainnet-matrix.md', 'guide/mainnet-matrix.md'),
            page('custodian-mode.md', 'guide/custodian-mode.md'),
            page('levels.md', 'guide/levels.md'),
            page('questions.md', 'guide/questions.md'),
        ],
    },
    {
        key: 'space-cli',
        title: 'Command line',
        path: 'command-line',
        toc: [
            page('README.md', 'command-line/README.md'),
            page('checking-your-addresses.md', 'GUIDE.md'),
            page('migrating-your-outputs.md', 'MIGRATING.md'),
            page('custodian-mode.md', 'CUSTODY.md'),
            page('tutorial-regtest.md', 'command-line/tutorial-regtest.md'),
            group('Reference'),
            page('reference/bmk.md', 'command-line/reference/bmk.md'),
            page('reference/bmk-facts.md', 'command-line/reference/bmk-facts.md'),
            page('reference/bmk-custody.md', 'command-line/reference/bmk-custody.md'),
            page('reference/bmk-api.md', 'command-line/reference/bmk-api.md'),
        ],
    },
    {
        key: 'space-developers',
        title: 'Developers',
        path: 'developers',
        toc: [
            page('README.md', 'developers/README.md'),
            page('integrating.md', 'INTEGRATING.md'),
            page('api.md', 'API.md'),
            page('api-stability.md', 'API-STABILITY.md'),
            page('facts-format.md', 'FACTS-FORMAT.md'),
            page('building.md', 'developers/building.md'),
            group('In detail'),
            page('what-it-does.md', 'developers/what-it-does.md'),
            page('scanning.md', 'developers/scanning.md'),
            page('migration.md', 'developers/migration.md'),
            page('site.md', 'developers/site.md'),
            page('verification.md', 'developers/verification.md'),
            page('layout.md', 'developers/layout.md'),
            group('Releases'),
            page('publishing.md', 'PUBLISHING.md'),
            page('releasing.md', 'RELEASING.md'),
            page('release-notes-0.2.0.md', 'release-notes-0.2.0.md'),
            page('release-notes-0.1.5.md', 'release-notes-0.1.5.md'),
            page('release-notes-0.1.4.md', 'release-notes-0.1.4.md'),
            page('release-notes-0.1.3.md', 'release-notes-0.1.3.md'),
            page('release-notes-0.1.2.md', 'release-notes-0.1.2.md'),
            page('release-notes-0.1.1.md', 'release-notes-0.1.1.md'),
            page('release-notes-0.1.0.md', 'release-notes-0.1.0.md'),
            group('Security'),
            link('The threat model', `${REPOSITORY}/blob/main/THREAT-MODEL.md`),
        ],
    },
];

/** The README of the tree's repository: what it is, and where to change it. */
export const ROOT_README = `# ${SITE_TITLE}: documentation

The pages of the documentation site of ${SITE_TITLE}, as GitBook's site Git Sync reads them
(\`gitbook-docs.yaml\`): three spaces, \`guide/\`, \`command-line/\` and \`developers/\`.

This tree is written by \`scripts/publish-docs.mjs\` from \`docs/\` of
[btcmigrationkit/btc-migration-kit](${REPOSITORY}), where the pages are held to the tools by its
tests. Change them there: a change made here is replaced by the next tree.
`;

const PICTURE = /\.(png|jpe?g|gif|svg|webp)$/i;

/** The pages of a space, in the order of its table of contents. */
export const pagesOf = (space) => space.toc.filter((e) => e.out);

/** Every Markdown file of `dir`, at any depth, as `/`-separated paths from `dir`, sorted. */
export function markdownUnder(dir, at = '') {
    const out = [];
    for (const e of readdirSync(join(dir, at), { withFileTypes: true })) {
        const p = at ? `${at}/${e.name}` : e.name;
        if (e.isDirectory()) out.push(...markdownUnder(dir, p));
        else if (e.name.endsWith('.md')) out.push(p);
    }
    return out.sort();
}

/** The lines of a text, each with whether it is inside a block of code (its fences count as inside). */
function linesOf(text) {
    let inside = false;
    return text.split('\n').map((line) => {
        const fence = line.trimStart().startsWith('```');
        const code = inside || fence;
        if (fence) inside = !inside;
        return { line, code };
    });
}

const LINK = /(!?)\[([^\]]*)\]\(([^)\s]+)((?:\s+"[^"]*")?)\)/g;

/** The spans of inline code of a line, as [start, end) offsets. */
function codeSpans(line) {
    return [...line.matchAll(/(`+)[^`][\s\S]*?\1/g)].map((m) => [m.index, m.index + m[0].length]);
}

/** Replaces each link and picture of a line's prose with what `f` gives; inline code is left as it is. */
function mapLinks(line, f) {
    const spans = codeSpans(line);
    return line.replace(LINK, (whole, bang, text, target, title, at) =>
        spans.some(([s, e]) => at >= s && at < e) ? whole : f({ picture: bang === '!', text, target, title }));
}

/** The links and pictures of a text's prose: { picture, text, target }. */
export function linksOf(text) {
    const out = [];
    for (const { line, code } of linesOf(text)) {
        if (!code) {
            mapLinks(line, (l) => {
                out.push(l);
                return '';
            });
        }
    }
    return out;
}

/** The keys a page's front matter may hold: two GitBook reads, and no other. */
export const FRONT_MATTER_KEYS = ['description', 'icon'];

/**
 * Whether YAML reads `value` as this very text: in double quotes with no `"` and no `\` inside, or a
 * plain text that starts with a letter or a digit, holds no `: `, no ` #` and no tab, does not end with
 * `:` or a space, and is not a word, a number or a date YAML reads as something else.
 */
export function yamlText(value) {
    if (value.startsWith('"')) return value.length >= 2 && value.endsWith('"') && !/["\\]/.test(value.slice(1, -1));
    const first = value[0] ?? '';
    const other = /^(true|false|null|yes|no|on|off|y|n)$/i.test(value) || (/^[0-9]/.test(value) && !value.includes(' '));
    return /^[\p{L}\p{N}]/u.test(first) && !other && !value.includes(': ') && !value.includes(' #') && !value.includes('\t') && !value.endsWith(':') && value === value.trimEnd();
}

/**
 * The faults of a page's front matter. A page carries none, or one in a subset of YAML that is valid
 * by construction: lines `key: value`, a key of FRONT_MATTER_KEYS once each, a value yamlText accepts,
 * closed by a line `---`. GitBook stops importing the whole site, without a word, at one it cannot read.
 */
export function frontMatterProblems(name, text) {
    if (!text.startsWith('---')) return [];
    if (!text.startsWith('---\n')) return [`${name}: the front matter does not open with a line ---`];
    const rest = text.slice(4);
    const end = rest.startsWith('---\n') ? 0 : rest.indexOf('\n---\n');
    if (end < 0) return [`${name}: the front matter is not closed by a line ---`];
    if (end === 0) return [];
    const out = [];
    const keys = new Set();
    rest.slice(0, end).split('\n').forEach((line, i) => {
        const at = `${name}: line ${i + 2} of the front matter`;
        const cut = line.indexOf(': ');
        if (cut < 0) return out.push(`${at} is not \`key: value\``);
        const [key, value] = [line.slice(0, cut), line.slice(cut + 2)];
        if (!FRONT_MATTER_KEYS.includes(key)) out.push(`${at}: ${key} is not a key a page may carry`);
        else if (keys.has(key)) out.push(`${at}: ${key} is given twice`);
        keys.add(key);
        if (!yamlText(value)) out.push(`${at}: YAML would not read the value of ${key} as a text: put it in double quotes`);
    });
    return out;
}

/** A page's text without its front matter. */
export function bodyOf(text) {
    if (!text.startsWith('---\n')) return text;
    const rest = text.slice(4);
    if (rest.startsWith('---\n')) return rest.slice(4);
    const end = rest.indexOf('\n---\n');
    return end < 0 ? text : rest.slice(end + 5);
}

/** A page's title: its first line, a heading of level 1, without its `#`. */
export function titleOf(text) {
    const first = bodyOf(text).split('\n')[0];
    return first.startsWith('# ') ? first.slice(2).trim() : null;
}

/** A title as a table of contents shows it: no backticks, no square brackets. */
const label = (title) => title.replace(/`/g, '').replace(/[[\]]/g, '');

/** The table of contents of a space, its titles read from the pages written. */
export function summaryOf(space, titles) {
    const lines = ['# Table of contents', ''];
    for (const e of space.toc) {
        if (e.group) lines.push('', `## ${e.group}`, '');
        else if (e.link) lines.push(`* [${label(e.link)}](${e.url})`);
        else lines.push(`* [${label(titles.get(e.out))}](${e.out})`);
    }
    return `${lines.join('\n').replace(/\n{3,}/g, '\n\n')}\n`;
}

/** The entries of a table of contents: each `* [title](target)` line, in order. */
export function summaryEntries(text) {
    return [...text.matchAll(/^\s*\* \[([^\]]*)\]\(([^)\s]+)\)/gm)].map((m) => ({ title: m[1], target: m[2] }));
}

/**
 * Whether YAML reads `v` written plain as this very text, in the narrow form this file uses: letters,
 * digits, spaces and `._/:$-`, no `: ` and no ` #`, not starting like a number, not a word YAML reads
 * as something else.
 */
export function plainSafe(v) {
    return /^[\p{L}\p{N}.$/][\p{L}\p{N} ._/:$-]*$/u.test(v) && !/: | #/.test(v) && !/[: ]$/.test(v)
        && !/^(true|false|null|yes|no|on|off|y|n)$/i.test(v) && !/^[0-9]/.test(v) && !/^\.[0-9]/.test(v);
}

/** A value of gitbook-docs.yaml, as this script writes it: plain when plainSafe, else in double quotes. */
const scalar = (v) => (typeof v === 'boolean' ? String(v) : plainSafe(v) ? v : JSON.stringify(v));

/** The site's configuration, as an object. */
export function siteOf(spaces = SPACES) {
    return {
        $schema: SCHEMA,
        site: {
            title: SITE_TITLE,
            structure: spaces.map((s) => ({
                type: 'space',
                key: s.key,
                title: s.title,
                path: s.path,
                ...(s.default ? { default: true } : {}),
                content: { directory: `./${s.path}` },
            })),
        },
    };
}

/** gitbook-docs.yaml: block YAML of maps, lists of maps and scalars, two spaces per level. */
export function yamlOf(value, indent = '') {
    const out = [];
    for (const [k, v] of Object.entries(value)) {
        if (Array.isArray(v)) {
            out.push(`${indent}${k}:`);
            for (const item of v) {
                const lines = yamlOf(item, `${indent}    `).split('\n').filter(Boolean);
                out.push(`${indent}  - ${lines[0].trimStart()}`, ...lines.slice(1));
            }
        } else if (typeof v === 'object' && v !== null) {
            out.push(`${indent}${k}:`, yamlOf(v, `${indent}  `).replace(/\n$/, ''));
        } else out.push(`${indent}${k}: ${scalar(v)}`);
    }
    return `${out.join('\n')}\n`;
}

/**
 * Reads the subset of YAML yamlOf writes, and refuses anything else: maps, lists of maps, plain or
 * double-quoted texts, true and false. A key given twice in one map is refused, as YAML refuses it.
 */
export function readYaml(text) {
    const lines = text.split('\n').filter((l) => l.trim() !== '' && !l.trimStart().startsWith('#'));
    let i = 0;
    const fail = (why) => {
        throw new Error(`gitbook-docs.yaml, line ${i + 1}: ${why}`);
    };
    const value = (raw) => {
        if (raw === 'true' || raw === 'false') return raw === 'true';
        if (raw.startsWith('"')) {
            try {
                return JSON.parse(raw);
            } catch {
                fail('a quoted text YAML would not read');
            }
        }
        if (!plainSafe(raw)) fail(`a value YAML would read otherwise, or not in this file's form: ${raw}`);
        return raw;
    };
    const indentOf = (l) => l.length - l.trimStart().length;
    function map(indent) {
        const out = {};
        while (i < lines.length) {
            const l = lines[i];
            const at = indentOf(l);
            if (at < indent) break;
            if (at > indent) fail('an indentation this file does not use');
            if (l.trimStart().startsWith('- ')) break;
            const m = /^([$A-Za-z][\w$-]*):(?: (.*))?$/.exec(l.trimStart());
            if (!m) fail('not `key: value`');
            if (Object.hasOwn(out, m[1])) fail(`the key ${m[1]} is given twice`);
            i += 1;
            if (m[2] !== undefined) out[m[1]] = value(m[2]);
            else if (i < lines.length && lines[i].trimStart().startsWith('- ') && indentOf(lines[i]) === indent + 2) out[m[1]] = list(indent + 2);
            else if (i < lines.length && indentOf(lines[i]) === indent + 2) out[m[1]] = map(indent + 2);
            else if (i < lines.length && indentOf(lines[i]) > indent) fail('an indentation this file does not use');
            else fail(`${m[1]} has no value`);
        }
        return out;
    }
    function list(indent) {
        const out = [];
        while (i < lines.length && indentOf(lines[i]) === indent && lines[i].trimStart().startsWith('- ')) {
            lines[i] = `${' '.repeat(indent + 2)}${lines[i].trimStart().slice(2)}`;
            out.push(map(indent + 2));
        }
        return out;
    }
    const doc = map(0);
    if (i < lines.length) fail('a line outside the structure');
    return doc;
}

const SITE_KEYS = ['$schema', 'version', 'site', 'openapi'];
const SPACE_KEYS = ['type', 'key', 'title', 'localizedTitle', 'path', 'default', 'hidden', 'draft', 'condition', 'content'];

/**
 * The faults of a site's configuration against the rules of its schema that a sync checks: every key
 * unique, exactly one default space at the top level, each space with its key, title, path and
 * directory, no property the schema does not know, no `..` in a directory, and each directory a folder
 * of `out` with its README.md and SUMMARY.md.
 */
export function siteProblems(site, out) {
    const found = [];
    for (const k of Object.keys(site)) if (!SITE_KEYS.includes(k)) found.push(`the file has a property ${k} the schema does not know`);
    const s = site.site;
    if (!s || typeof s.title !== 'string' || s.title.length < 1) found.push('the site has no title');
    for (const k of Object.keys(s ?? {})) if (!['title', 'structure'].includes(k)) found.push(`the site has a property ${k} the schema does not know`);
    const nodes = Array.isArray(s?.structure) ? s.structure : [];
    if (nodes.length === 0) found.push('the site has no space');
    const keys = new Set();
    for (const n of nodes) {
        if (n.type !== 'space') {
            found.push(`${n.key}: only spaces are listed at the top level here, not ${n.type}`);
            continue;
        }
        for (const k of Object.keys(n)) if (!SPACE_KEYS.includes(k)) found.push(`${n.key}: a property ${k} the schema does not know`);
        for (const k of ['key', 'title', 'path']) if (typeof n[k] !== 'string' || n[k].length < 1 || n[k].length > 100) found.push(`${n.key ?? '?'}: no valid ${k}`);
        if (keys.has(n.key)) found.push(`${n.key}: the key is given twice`);
        keys.add(n.key);
        if (n.default !== undefined && typeof n.default !== 'boolean') found.push(`${n.key}: default is not true or false`);
        const dir = n.content?.directory;
        for (const k of Object.keys(n.content ?? {})) if (!['directory', 'language'].includes(k)) found.push(`${n.key}: content has a property ${k} the schema does not know`);
        if (typeof dir !== 'string' || dir.length < 1) found.push(`${n.key}: no content.directory`);
        else if (dir.split('/').includes('..')) found.push(`${n.key}: content.directory ${dir} climbs out of the site's folder`);
        else if (out) {
            const at = join(out, dir);
            if (!existsSync(at) || !statSync(at).isDirectory()) found.push(`${n.key}: content.directory ${dir} is not a folder of the tree`);
            else for (const f of ['README.md', 'SUMMARY.md']) if (!existsSync(join(at, f))) found.push(`${n.key}: ${dir} has no ${f}`);
        }
    }
    const defaults = nodes.filter((n) => n.default === true).length;
    if (defaults !== 1) found.push(`the site marks ${defaults} default spaces, not one`);
    return found;
}

/** Whether `path` (from the repository's root) names a file or a folder of `root`. */
const existsIn = (root, path) => path !== '' && !path.split('/').includes('..') && existsSync(join(root, ...path.split('/')));

/** The faults of a link to this repository on GitHub: one that names no file or folder of it. */
export function repositoryLinkProblem(root, url) {
    const m = new RegExp(`^${REPOSITORY.replace(/[.]/g, '\\.')}/(blob|tree)/main/([^#?]+)`).exec(url);
    if (!m) return null;
    return existsIn(root, decodeURI(m[2])) ? null : `${url} names nothing in the repository`;
}

/**
 * Writes the tree into `out` from the repository at `root`. Returns what it wrote; throws, writing
 * nothing, at the first fault of the sources.
 */
export function publish({ root = ROOT, out, spaces = SPACES } = {}) {
    if (!out) throw new Error('give the folder to write the tree in: --out DIR');
    const docs = join(root, 'docs');
    const where = resolve(out);
    const inside = relative(resolve(root), where);
    if (inside === '' || (!inside.startsWith('..') && !inside.startsWith(sep) && !/^[A-Za-z]:/.test(inside))) {
        throw new Error(`${out} is inside the repository: write the tree elsewhere`);
    }
    // Where each page of docs/ goes: its space and its path there.
    const placed = new Map();
    for (const space of spaces) {
        const pages = pagesOf(space);
        if (pages[0]?.out !== 'README.md') throw new Error(`${space.key}: its first page is not README.md`);
        for (const p of pages) {
            if (placed.has(p.from)) throw new Error(`docs/${p.from} is in two places`);
            if (!existsSync(join(docs, p.from))) throw new Error(`${space.key}: docs/${p.from} does not exist`);
            placed.set(p.from, { space, out: p.out });
        }
    }
    const unplaced = markdownUnder(docs).filter((p) => !placed.has(p));
    if (unplaced.length) throw new Error(`pages of docs/ in no space: ${unplaced.join(', ')} (add them to SPACES in scripts/publish-docs.mjs)`);

    // Every page written, its links rewritten; the pictures each space shows.
    const files = new Map();
    const pictures = new Map();
    const faults = [];
    for (const space of spaces) {
        const titles = new Map();
        for (const p of pagesOf(space)) {
            const text = readFileSync(join(docs, p.from), 'utf8');
            faults.push(...frontMatterProblems(`docs/${p.from}`, text));
            const title = titleOf(text);
            if (!title) faults.push(`docs/${p.from}: does not open with its title (# ...)`);
            titles.set(p.out, title ?? p.out);
            if (/\b(href|src)\s*=\s*["']/.test(linesOf(text).filter((l) => !l.code).map((l) => l.line).join('\n'))) {
                faults.push(`docs/${p.from}: an HTML link or picture, which this script does not rewrite`);
            }
            const rewrite = (target, picture) => {
                if (/^[a-z][a-z0-9+.-]*:/i.test(target)) {
                    const bad = repositoryLinkProblem(root, target);
                    if (bad) faults.push(`docs/${p.from}: ${bad}`);
                    return target;
                }
                const [path, fragment] = target.split('#');
                if (fragment !== undefined) {
                    faults.push(`docs/${p.from}: ${target}: a #fragment, which GitBook's anchors would not match: link the page`);
                    return target;
                }
                const at = posix.normalize(posix.join('docs', posix.dirname(p.from), path));
                if (at.startsWith('..') || !existsIn(root, at)) {
                    faults.push(`docs/${p.from}: ${target} leads to nothing in the repository`);
                    return target;
                }
                const isDir = statSync(join(root, ...at.split('/'))).isDirectory();
                if (at.startsWith('docs/') && at.endsWith('.md')) {
                    const to = placed.get(at.slice(5));
                    if (to.space === space) return posix.relative(posix.dirname(p.out), to.out) || posix.basename(to.out);
                    return `${REPOSITORY}/blob/main/${at}`;
                }
                if (at.startsWith('docs/') && PICTURE.test(at)) {
                    const cut = at.lastIndexOf('/images/');
                    if (cut < 0) {
                        faults.push(`docs/${p.from}: ${target}: a picture outside an images/ folder`);
                        return target;
                    }
                    const dest = at.slice(cut + 1);
                    const key = `${space.path}/${dest}`;
                    if (pictures.has(key) && pictures.get(key) !== at) faults.push(`${key}: two pictures would be written there`);
                    pictures.set(key, at);
                    return posix.relative(posix.dirname(p.out), dest);
                }
                if (picture) faults.push(`docs/${p.from}: ${target}: a picture that is not an image file`);
                return `${REPOSITORY}/${isDir ? 'tree' : 'blob'}/main/${at}`;
            };
            const written = linesOf(text)
                .map(({ line, code }) => (code ? line : mapLinks(line, (l) => `${l.picture ? '!' : ''}[${l.text}](${rewrite(l.target, l.picture)}${l.title})`)))
                .join('\n');
            files.set(`${space.path}/${p.out}`, written);
        }
        for (const e of space.toc.filter((x) => x.link)) {
            const bad = repositoryLinkProblem(root, e.url);
            if (bad) faults.push(`${space.key}: ${bad}`);
        }
        files.set(`${space.path}/SUMMARY.md`, summaryOf(space, titles));
    }
    if (faults.length) throw new Error(`nothing written:\n${faults.join('\n')}`);
    const site = siteOf(spaces);
    files.set('gitbook-docs.yaml', yamlOf(site));
    files.set('README.md', ROOT_README);

    // The folder: new, empty but for .git, or an earlier tree of this script.
    if (existsSync(where)) {
        const entries = readdirSync(where).filter((e) => e !== '.git');
        if (entries.length && !entries.includes('gitbook-docs.yaml')) {
            throw new Error(`${out} holds files and no gitbook-docs.yaml: it is not a tree of this script, and nothing was touched`);
        }
        for (const e of entries) rmSync(join(where, e), { recursive: true, force: true });
    }
    for (const [name, text] of [...files].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
        mkdirSync(dirname(join(where, name)), { recursive: true });
        writeFileSync(join(where, name), text);
    }
    for (const [name, from] of [...pictures].sort()) {
        mkdirSync(dirname(join(where, name)), { recursive: true });
        copyFileSync(join(root, ...from.split('/')), join(where, name));
    }
    const found = treeProblems(where, root);
    if (found.length) throw new Error(`the tree written has faults:\n${found.join('\n')}`);
    return { pages: [...files.keys()].filter((f) => f.includes('/') && f.endsWith('.md') && !f.endsWith('/SUMMARY.md')).length, pictures: pictures.size, spaces: spaces.length };
}

/** Every file of a folder, at any depth, as `/`-separated paths, .git aside, sorted. */
export function filesUnder(dir, at = '') {
    const out = [];
    for (const e of readdirSync(join(dir, at), { withFileTypes: true })) {
        if (e.name === '.git') continue;
        const p = at ? `${at}/${e.name}` : e.name;
        if (e.isDirectory()) out.push(...filesUnder(dir, p));
        else out.push(p);
    }
    return out.sort();
}

/**
 * The faults of a written tree, read back from the disk: its configuration against the schema's rules;
 * in each space, a page its table of contents does not list or an entry that is no page of it, a
 * relative link or picture that leads out of the space or to nothing, a link to this repository that
 * names nothing, a picture no page shows or one without its text and caption, a page that does not
 * open with its title or whose title is not its entry's, a front matter.
 */
export function treeProblems(out, root = ROOT) {
    const found = [];
    let site;
    try {
        site = readYaml(readFileSync(join(out, 'gitbook-docs.yaml'), 'utf8'));
    } catch (e) {
        return [`gitbook-docs.yaml: ${e.message}`];
    }
    found.push(...siteProblems(site, out).map((f) => `gitbook-docs.yaml: ${f}`));
    const dirs = (site.site?.structure ?? []).map((n) => n.content?.directory?.replace(/^\.\//, '')).filter(Boolean);
    for (const f of filesUnder(out)) {
        if (f !== 'gitbook-docs.yaml' && f !== 'README.md' && !dirs.some((d) => f.startsWith(`${d}/`))) found.push(`${f}: in no space`);
    }
    if (existsSync(join(out, 'README.md'))) {
        for (const l of linksOf(readFileSync(join(out, 'README.md'), 'utf8'))) {
            if (!/^[a-z][a-z0-9+.-]*:/i.test(l.target)) found.push(`README.md: ${l.target}: a relative link, which leads nowhere outside the spaces`);
            const bad = repositoryLinkProblem(root, l.target);
            if (bad) found.push(`README.md: ${bad}`);
        }
    }
    for (const dir of dirs) {
        if (!existsSync(join(out, dir))) continue;
        const all = filesUnder(join(out, dir));
        const pages = all.filter((f) => f.endsWith('.md') && f !== 'SUMMARY.md');
        const summary = existsSync(join(out, dir, 'SUMMARY.md')) ? readFileSync(join(out, dir, 'SUMMARY.md'), 'utf8') : '';
        const entries = summaryEntries(summary).filter((e) => !/^[a-z][a-z0-9+.-]*:/i.test(e.target));
        const listed = new Set();
        for (const e of entries) {
            if (!pages.includes(e.target)) found.push(`${dir}/SUMMARY.md: ${e.target} is not a page of the space`);
            if (listed.has(e.target)) found.push(`${dir}/SUMMARY.md: ${e.target} is listed twice`);
            listed.add(e.target);
            if (pages.includes(e.target) && label(titleOf(readFileSync(join(out, dir, e.target), 'utf8')) ?? '') !== e.title) {
                found.push(`${dir}/SUMMARY.md: the entry of ${e.target} is not the page's title`);
            }
        }
        if (entries[0]?.target !== 'README.md') found.push(`${dir}/SUMMARY.md: the first entry is not README.md`);
        for (const e of summaryEntries(summary).filter((x) => /^[a-z][a-z0-9+.-]*:/i.test(x.target))) {
            const bad = repositoryLinkProblem(root, e.target);
            if (bad) found.push(`${dir}/SUMMARY.md: ${bad}`);
        }
        for (const p of pages.filter((x) => !listed.has(x))) found.push(`${dir}/${p}: not in the table of contents, so GitBook leaves it out`);
        const shown = new Set();
        for (const p of pages) {
            const text = readFileSync(join(out, dir, p), 'utf8');
            found.push(...frontMatterProblems(`${dir}/${p}`, text));
            if (!titleOf(text)) found.push(`${dir}/${p}: does not open with its title (# ...)`);
            for (const l of linksOf(text)) {
                if (/^[a-z][a-z0-9+.-]*:/i.test(l.target)) {
                    const bad = repositoryLinkProblem(root, l.target);
                    if (bad) found.push(`${dir}/${p}: ${bad}`);
                    continue;
                }
                const at = posix.normalize(posix.join(posix.dirname(p), l.target.split('#')[0]));
                if (l.target.includes('#')) found.push(`${dir}/${p}: ${l.target}: a #fragment`);
                if (at.startsWith('..')) found.push(`${dir}/${p}: ${l.target} leads out of the space`);
                else if (!all.includes(at)) found.push(`${dir}/${p}: ${l.target} leads to nothing`);
                if (l.picture) {
                    shown.add(at);
                    if (!l.text.trim()) found.push(`${dir}/${p}: the picture ${l.target} says nothing of what it shows`);
                }
            }
            const lines = text.split('\n');
            lines.forEach((line, i) => {
                if (!line.startsWith('![')) return;
                // The caption: the paragraph after the picture, in italics, on one line or several.
                const from = lines.findIndex((x, k) => k > i && x.trim() !== '');
                const caption = from < 0 ? '' : lines.slice(from, lines.findIndex((x, k) => k > from && x.trim() === '') >>> 0).join(' ').trim();
                if (!/^\*[^*\s][^*]*\*$/.test(caption)) found.push(`${dir}/${p}: the picture on line ${i + 1} has no caption in italics under it`);
            });
        }
        for (const f of all.filter((x) => PICTURE.test(x) && !shown.has(x))) found.push(`${dir}/${f}: a picture no page shows`);
    }
    return found;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const args = process.argv.slice(2);
    const at = args.indexOf('--out');
    const out = at >= 0 ? args[at + 1] : undefined;
    if (!out || args.length !== 2) {
        console.error('usage: node scripts/publish-docs.mjs --out DIR');
        process.exit(2);
    }
    try {
        const r = publish({ out });
        console.log(`publish-docs: ${r.spaces} spaces, ${r.pages} pages, ${r.pictures} pictures written to ${out}`);
    } catch (e) {
        console.error(`publish-docs: ${e.message}`);
        process.exit(1);
    }
}
