// The rules of .github/workflows/release.yml on signing and provenance, read from the workflow itself
// (scripts/release-signing.test.mjs, step `repo` of scripts/ci.sh):
//
//   attested    every file the release receives, SHA256SUMS included, is attested by GitHub's build
//               provenance, in a job that runs after every build, before the release is published;
//   gated       every step that signs, notarizes, checks a signature or receives a signing secret runs
//               only under the condition of its route (the Apple secrets, or the variable
//               WINDOWS_SIGNING), on the system it signs for, and no condition lets it run otherwise;
//   neutral     with no signing setting the release receives the files of the convention, under their
//               names, and no step that signs runs;
//   isolated    no job that compiles reads a secret or holds a token that can write: the build scripts
//               and procedural macros of every crate it compiles run on its runner, where a step is
//               no boundary (the job's token and every secret the job reads "can be harvested",
//               docs.github.com/en/actions/concepts/security/compromised-runners, as quoted by
//               scripts/audit3-workflows.test.mjs); the jobs that compile hand
//               their files on as artifacts of the run, and the jobs that sign or write the release
//               compile nothing (the window built by cargo tauri build --no-bundle in one job, then
//               packaged, signed and notarized by Tauri's cargo tauri bundle in another);
//   checkout    every checkout names the tag in full (refs/tags/...): by a bare name, actions/checkout
//               takes a branch of that name first, and the files would be attested as the tag's;
//   pinned      every action is pinned to a commit, the version it is named in a comment;
//   permissions each job may do only what it needs: read the source, write the release, read the
//               run's artifacts for SignPath, and, in the job that attests and in no other, the OIDC
//               token and the attestations.
//
//   node scripts/release-signing.mjs     every finding, one line each (exit 1 if any)
//
// The workflow is read by a reader of the subset of YAML that workflows use (parseYaml) and its
// conditions by an evaluator of GitHub's expressions (evaluate); a run is simulated job by job and
// matrix entry by matrix entry, with the secrets and variables a test gives (simulate).

import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ROOT, unpinnedActions } from './repo-checks.mjs';

export const RELEASE_WORKFLOW = '.github/workflows/release.yml';
/** The version a simulated run builds: the names of RELEASING.md's table. */
export const VERSION = 'X.Y.Z';
/** The repository the attestations name. */
export const REPOSITORY = 'btcmigrationkit/btc-migration-kit';

// ---- A reader of the YAML of workflows: block maps and sequences, flow sequences and maps, quoted
// and plain scalars, literal and folded block scalars, comments. Every scalar is read as a string.

export function parseYaml(text) {
    const lines = text.replace(/\r\n?/g, '\n').split('\n');
    const n = lines.length;
    let i = 0;
    const indentOf = (l) => /^ */.exec(l)[0].length;
    const blank = (l) => /^\s*(#.*)?$/.test(l);
    const skip = () => {
        while (i < n && blank(lines[i])) i++;
    };
    const isItem = (l, ind) => indentOf(l) === ind && /^ *-( |$)/.test(l);
    const KEY = /^([A-Za-z_][A-Za-z0-9_.-]*|'[^']*'|"[^"]*") *:(?: +(.*))?$/;

    function node(ind) {
        skip();
        if (i >= n || indentOf(lines[i]) < ind) return null;
        const at = indentOf(lines[i]);
        return isItem(lines[i], at) ? sequence(at) : map(at);
    }
    function sequence(ind) {
        const out = [];
        for (;;) {
            skip();
            if (i >= n || !isItem(lines[i], ind)) break;
            const after = lines[i].slice(ind + 1);
            const rest = after.replace(/^ +/, '');
            const at = ind + 1 + after.length - rest.length;
            if (rest === '' || rest.startsWith('#')) {
                i++;
                out.push(node(ind + 1));
            } else if (KEY.test(rest)) {
                lines[i] = ' '.repeat(at) + rest;
                out.push(map(at));
            } else {
                i++;
                out.push(scalar(uncomment(rest)));
            }
        }
        return out;
    }
    function map(ind) {
        const out = {};
        for (;;) {
            skip();
            if (i >= n || indentOf(lines[i]) !== ind || isItem(lines[i], ind)) break;
            const m = KEY.exec(lines[i].slice(ind));
            if (!m) throw new Error(`yaml: line ${i + 1} is not a key: ${lines[i].trim()}`);
            i++;
            const key = unquote(m[1]);
            const value = uncomment(m[2] ?? '');
            if (value === '') {
                skip();
                out[key] = i < n && (indentOf(lines[i]) > ind || isItem(lines[i], ind)) ? node(indentOf(lines[i])) : null;
            } else if (/^[|>][+-]?$/.test(value)) out[key] = block(ind, value);
            else out[key] = scalar(value);
        }
        return out;
    }
    function block(ind, header) {
        const body = [];
        let at = null;
        while (i < n) {
            const l = lines[i];
            if (l.trim() === '') {
                body.push('');
                i++;
                continue;
            }
            const li = indentOf(l);
            if (li <= ind || (at !== null && li < at)) break;
            if (at === null) at = li;
            body.push(l.slice(at));
            i++;
        }
        while (body.length && body[body.length - 1] === '') body.pop();
        const text = header[0] === '|' ? body.join('\n') : body.join('\n').replace(/([^\n])\n(?=[^\n])/g, '$1 ');
        return header.includes('-') || text === '' ? text : `${text}\n`;
    }
    return node(0);
}

/** A plain or quoted value with its trailing comment taken off (a # after a space, outside quotes). */
function uncomment(text) {
    let quote = null;
    for (let k = 0; k < text.length; k++) {
        const c = text[k];
        if (quote) {
            if (c === quote) quote = null;
        } else if (c === "'" || c === '"') quote = c;
        else if (c === '#' && (k === 0 || /\s/.test(text[k - 1]))) return text.slice(0, k).trim();
    }
    return text.trim();
}

const unquote = (s) => (s.startsWith("'") ? s.slice(1, -1).replace(/''/g, "'") : s.startsWith('"') ? JSON.parse(s) : s);

/** The parts of a flow collection's inside, split at its own commas. */
function splitFlow(inner) {
    const parts = [];
    let depth = 0;
    let quote = null;
    let start = 0;
    for (let k = 0; k < inner.length; k++) {
        const c = inner[k];
        if (quote) {
            if (c === quote) quote = null;
        } else if (c === "'" || c === '"') quote = c;
        else if (c === '[' || c === '{') depth++;
        else if (c === ']' || c === '}') depth--;
        else if (c === ',' && depth === 0) {
            parts.push(inner.slice(start, k));
            start = k + 1;
        }
    }
    parts.push(inner.slice(start));
    return parts.map((p) => p.trim()).filter((p) => p !== '');
}

function scalar(v) {
    if (v.startsWith('[') && v.endsWith(']')) return splitFlow(v.slice(1, -1)).map(scalar);
    if (v.startsWith('{') && v.endsWith('}')) {
        const out = {};
        for (const part of splitFlow(v.slice(1, -1))) {
            const m = /^([^:]+?) *: *(.*)$/.exec(part);
            if (!m) throw new Error(`yaml: not a pair of a flow map: ${part}`);
            out[unquote(m[1].trim())] = scalar(m[2].trim());
        }
        return out;
    }
    if (v.startsWith("'") || v.startsWith('"')) return unquote(v);
    return v;
}

// ---- GitHub's expressions: literals, the contexts' properties, ! == != && || and parentheses, and the
// functions a workflow's condition uses.

function tokenize(src) {
    const out = [];
    const re = /\s*(?:(\|\||&&|==|!=|<=|>=|[!()<>,])|'((?:[^']|'')*)'|(-?\d+(?:\.\d+)?)|([A-Za-z_][A-Za-z0-9_.*-]*))/y;
    let m;
    re.lastIndex = 0;
    while (re.lastIndex < src.length) {
        if (/^\s*$/.test(src.slice(re.lastIndex))) break;
        m = re.exec(src);
        if (!m) throw new Error(`expression: cannot read "${src.slice(re.lastIndex)}"`);
        if (m[1]) out.push({ t: 'op', v: m[1] });
        else if (m[2] !== undefined) out.push({ t: 'str', v: m[2].replace(/''/g, "'") });
        else if (m[3]) out.push({ t: 'num', v: Number(m[3]) });
        else out.push({ t: 'id', v: m[4] });
    }
    return out;
}

const truthy = (v) => !(v === false || v === null || v === undefined || v === '' || v === 0);
function equal(a, b) {
    if (typeof a === 'string' && typeof b === 'string') return a.toLowerCase() === b.toLowerCase();
    const num = (x) => (x === null || x === undefined ? 0 : typeof x === 'boolean' ? Number(x) : typeof x === 'string' ? (x.trim() === '' ? 0 : Number(x)) : x);
    return num(a) === num(b);
}
function lookup(ctx, path) {
    let v = ctx;
    for (const part of path.split('.')) {
        if (v === null || v === undefined || typeof v !== 'object') return null;
        v = Object.hasOwn(v, part) ? v[part] : null;
    }
    return v ?? null;
}
const FUNCTIONS = {
    always: () => true,
    success: () => true,
    failure: () => false,
    cancelled: () => false,
    toJSON: (x) => JSON.stringify(x, null, 2),
    contains: (a, b) => String(a ?? '').toLowerCase().includes(String(b ?? '').toLowerCase()),
    startsWith: (a, b) => String(a ?? '').toLowerCase().startsWith(String(b ?? '').toLowerCase()),
    endsWith: (a, b) => String(a ?? '').toLowerCase().endsWith(String(b ?? '').toLowerCase()),
};

/** The value of an expression (with or without its ${{ }}) in a context. */
export function evaluate(expression, ctx) {
    const src = expression.trim().replace(/^\$\{\{([\s\S]*)\}\}$/, '$1');
    const toks = tokenize(src);
    let p = 0;
    const peek = () => toks[p];
    const take = (v) => {
        const t = toks[p++];
        if (v !== undefined && (!t || t.v !== v)) throw new Error(`expression: "${v}" expected in ${src}`);
        return t;
    };
    function or() {
        let l = and();
        while (peek()?.v === '||') {
            take();
            const r = and();
            l = truthy(l) ? l : r;
        }
        return l;
    }
    function and() {
        let l = eq();
        while (peek()?.v === '&&') {
            take();
            const r = eq();
            l = truthy(l) ? r : l;
        }
        return l;
    }
    function eq() {
        let l = not();
        while (peek()?.v === '==' || peek()?.v === '!=') {
            const op = take().v;
            const e = equal(l, not());
            l = op === '==' ? e : !e;
        }
        return l;
    }
    function not() {
        if (peek()?.v === '!') {
            take();
            return !truthy(not());
        }
        return primary();
    }
    function primary() {
        const t = take();
        if (!t) throw new Error(`expression: ends too early: ${src}`);
        if (t.v === '(' && t.t === 'op') {
            const v = or();
            take(')');
            return v;
        }
        if (t.t === 'str' || t.t === 'num') return t.v;
        if (t.t === 'id') {
            if (t.v === 'true') return true;
            if (t.v === 'false') return false;
            if (t.v === 'null') return null;
            if (peek()?.v === '(') {
                take('(');
                const args = [];
                while (peek()?.v !== ')') {
                    args.push(or());
                    if (peek()?.v === ',') take(',');
                }
                take(')');
                if (!FUNCTIONS[t.v]) throw new Error(`expression: no function ${t.v}`);
                return FUNCTIONS[t.v](...args);
            }
            return lookup(ctx, t.v);
        }
        throw new Error(`expression: unexpected "${t.v}" in ${src}`);
    }
    const v = or();
    if (p !== toks.length) throw new Error(`expression: more after the end in ${src}`);
    return v;
}

/** A text with each ${{ }} replaced by its value, as GitHub writes it (true and false as words, null as nothing). */
export function interpolate(text, ctx) {
    return String(text ?? '').replace(/\$\{\{([\s\S]*?)\}\}/g, (_, e) => {
        const v = evaluate(e, ctx);
        return v === null || v === undefined ? '' : String(v);
    });
}

// ---- The steps that sign.

/** The actions that sign. */
export const SIGNING_ACTION = /^(signpath\/github-action-submit-signing-request|azure\/(artifact|trusted)-signing-action)@/i;
/** What a step's script does when it signs, notarizes, checks a signature or hands a signing secret on. */
export const SIGNING_RUN =
    /\b(codesign|notarytool|stapler|signtool|spctl)\b|\bsecurity (create-keychain|import)\b|Get-AuthenticodeSignature|\b(APPLE_CERTIFICATE|APPLE_CERTIFICATE_PASSWORD|APPLE_SIGNING_IDENTITY|APPLE_API_KEY_PATH|MACOS_SIGNING_CONFIG)=/;
/** A secret's value given as it is (not compared): `${{ secrets.NAME }}`. */
const SECRET_VALUE = /\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}/g;
/** The conditions of the routes, written as the workflow writes them. */
export const GATES = {
    "env.SIGN_MACOS == 'true'": 'apple',
    "env.NOTARIZE_MACOS == 'true'": 'apple',
    "vars.WINDOWS_SIGNING == 'signpath'": 'windows',
    "vars.WINDOWS_SIGNING == 'artifact-signing'": 'windows',
};
/** The conditions that keep a step to one system. */
const SYSTEMS = { apple: /^(matrix\.name == 'macos'|runner\.os == 'macOS')$/, windows: /^(matrix\.name == 'windows'|runner\.os == 'Windows')$/ };

const stepText = (step) => [step.run, ...Object.values(step.env ?? {}), ...Object.values(step.with ?? {})].filter((x) => typeof x === 'string').join('\n');
const secretValues = (step) => [...stepText(step).matchAll(SECRET_VALUE)].map((m) => m[1]).filter((s) => s !== 'GITHUB_TOKEN');
const stepName = (step, k) => step.name ?? step.uses ?? step.id ?? `step ${k + 1}`;
const attests = (step) => typeof step.uses === 'string' && /^actions\/attest(-build-provenance)?@/.test(step.uses);

/** The route a signing step belongs to, from what it does: apple, windows, or null. */
export function familyOf(step) {
    const text = `${stepText(step)}\n${step.uses ?? ''}`;
    if (/APPLE_|MACOS_SIGNING_CONFIG=|\bcodesign\b|notarytool|stapler|spctl|\bsecurity (create-keychain|import)\b/.test(text)) return 'apple';
    if (SIGNING_ACTION.test(step.uses ?? '') || /SIGNPATH|AZURE_|Authenticode|signtool/.test(text)) return 'windows';
    return null;
}

/** The steps of a job that sign, with their index: by their action, their script, a secret they receive, or an output a signing step reads. */
export function signingSteps(job) {
    const steps = job.steps ?? [];
    const signing = new Set();
    steps.forEach((s, k) => {
        if (SIGNING_ACTION.test(s.uses ?? '') || SIGNING_RUN.test(s.run ?? '') || secretValues(s).length > 0) signing.add(k);
    });
    for (const k of [...signing]) {
        for (const m of stepText(steps[k]).matchAll(/steps\.([A-Za-z0-9_-]+)\./g)) {
            const at = steps.findIndex((s) => s.id === m[1]);
            if (at >= 0) signing.add(at);
        }
    }
    return [...signing].sort((a, b) => a - b).map((k) => ({ index: k, step: steps[k], family: familyOf(steps[k]) ?? familyByOutput(steps, k) }));
}
/** The route of a step whose output a signing step reads (the artifact SignPath fetches). */
function familyByOutput(steps, k) {
    const id = steps[k].id;
    const reader = id && steps.find((s) => stepText(s).includes(`steps.${id}.`));
    return reader ? familyOf(reader) : null;
}

/** A condition's terms joined by &&, each written with single spaces; null if it has || or ! at its top. */
export function conjuncts(condition) {
    if (typeof condition !== 'string') return null;
    const src = condition.trim().replace(/^\$\{\{([\s\S]*)\}\}$/, '$1').trim();
    if (/\|\||(^|[^=])!(?!=)/.test(src) || /[()]/.test(src)) return null;
    return src.split('&&').map((t) => t.trim().replace(/\s+/g, ' ').replace(/"/g, "'"));
}

// ---- The steps that compile.

/** What a step's script does when it compiles code, and so runs build scripts and procedural macros:
 * cargo's builds (`cargo tauri build` among them, `cargo tauri bundle` not: it packages what was
 * built), the installation of a crate, and npm's installs and scripts. */
export const COMPILES = /\bcargo\s+(build|b|check|c|test|t|run|r|install|clippy|doc|package|publish|bench|rustc|tauri\s+(build|dev))\b|\bnpm\s+(ci|install|i|run|test|exec)\b|\bnpx\b|\bwasm-pack\b/;

/** The secrets a job names anywhere (its variables, its steps, its conditions): a runner receives every
 * secret its job names, so even a test of whether one is set counts. */
export const secretsRead = (job) => [...new Set([...JSON.stringify(job ?? {}).matchAll(/\bsecrets\.([A-Za-z0-9_]+)/g)].map((m) => m[1]))];

/** The scopes a job's token may write (write-all as itself); null when the repository's default decides. */
function writableScopes(permissions) {
    if (permissions === undefined || permissions === null) return null;
    if (typeof permissions === 'string') return /write/.test(permissions) ? [permissions] : [];
    return Object.entries(permissions).filter(([, level]) => level === 'write').map(([scope]) => `${scope}: write`);
}

/** The jobs that compile with a secret or a token that can write within reach. On a runner a step is
 * no boundary: the build scripts and procedural macros a build runs can read the job's token and every
 * secret the job reads, in any of its steps. So a job that compiles reads no secret and holds a token
 * that can only read; a secret given to the whole workflow reaches every job. */
export function isolationFindings(doc) {
    const out = [];
    for (const [k, v] of Object.entries(doc.env ?? {})) if (/\bsecrets\./.test(String(v))) out.push(`isolated: the workflow gives ${k}, read from a secret, to every job`);
    for (const [id, job] of Object.entries(doc.jobs ?? {})) {
        const steps = job.steps ?? [];
        const k = steps.findIndex((s) => COMPILES.test(s.run ?? ''));
        if (k < 0) continue;
        const where = `${id} compiles ("${stepName(steps[k], k)}")`;
        const scopes = writableScopes(job.permissions ?? doc.permissions);
        if (scopes === null) out.push(`isolated: ${where} with the repository's default token, which may write`);
        else if (scopes.length > 0) out.push(`isolated: ${where} with a token that can write (${scopes.join(', ')})`);
        const secrets = secretsRead(job);
        if (secrets.length > 0) out.push(`isolated: ${where} in a job that reads the secret${secrets.length > 1 ? 's' : ''} ${secrets.join(', ')}`);
    }
    return out;
}

/** The checkouts that do not name a tag in full: by a bare name, actions/checkout takes a branch of that
 * name before the tag (src/ref-helper.ts at the commit the workflow pins), and with no name at all the
 * commit of the event, a branch's head when the workflow is run by hand. */
export function checkoutFindings(doc) {
    const out = [];
    for (const [id, job] of Object.entries(doc.jobs ?? {})) {
        (job.steps ?? []).forEach((step, k) => {
            if (!/^actions\/checkout@/.test(step.uses ?? '')) return;
            const ref = String(step.with?.ref ?? '');
            if (!/^refs\/tags\/\S/.test(ref)) out.push(`checkout: ${id}: "${stepName(step, k)}" checks out ${ref === '' ? 'the commit of the event' : ref}, not a tag named in full (refs/tags/...)`);
        });
    }
    return out;
}

// ---- A run, simulated.

const OS = (runsOn) => (/^macos/.test(runsOn) ? 'macOS' : /^windows/.test(runsOn) ? 'Windows' : 'Linux');

/** The context of a job's run: the workflow's and the job's variables, its matrix entry, the secrets and variables given. */
function contextOf(doc, job, entry, { secrets = {}, vars = {}, event = 'push' } = {}) {
    const ctx = {
        github: { event_name: event, ref_name: `v${VERSION}`, event: { inputs: {} }, workspace: '/workspace', token: '***' },
        secrets,
        vars,
        matrix: entry,
        needs: { release: { outputs: { version: VERSION } } },
        steps: {},
        env: {},
    };
    ctx.runner = { os: OS(interpolate(job['runs-on'], ctx)) };
    for (const [k, v] of Object.entries(doc.env ?? {})) ctx.env[k] = interpolate(v, ctx);
    for (const [k, v] of Object.entries(job.env ?? {})) ctx.env[k] = interpolate(v, ctx);
    return ctx;
}

/** Each run of a job (one per matrix entry) and the steps that run in it, for the secrets and variables given. */
export function simulate(doc, settings = {}) {
    const runs = [];
    for (const [id, job] of Object.entries(doc.jobs ?? {})) {
        const entries = job.strategy?.matrix?.include ?? [{}];
        for (const entry of entries) {
            const ctx = contextOf(doc, job, entry, settings);
            const steps = (job.steps ?? []).map((step, index) => ({ step, index })).filter(({ step }) => step.if === undefined || truthy(evaluate(step.if, ctx)));
            runs.push({ id, job, entry, ctx, os: ctx.runner.os, steps });
        }
    }
    return runs;
}

/** A simple assignment of a shell text: NAME="value" alone on its line, the value made of words and $NAME or ${NAME}. */
const SHELL_ASSIGNMENT = /^\s*([A-Z_][A-Z0-9_]*)="([^"$]*(?:\$\{?[A-Z_][A-Z0-9_]*\}?[^"$]*)*)"\s*$/gm;
/** A shell word with $NAME and ${NAME} replaced from `values`. */
const expand = (word, values) => word.replace(/\$\{([A-Z_][A-Z0-9_]*)\}|\$([A-Z_][A-Z0-9_]*)/g, (all, a, b) => values[a ?? b] ?? all);

/**
 * The variables a shell text leaves set: `knownValues` (the job's env, the scripts run before), then each
 * of its simple assignments in order, its value expanded with the variables set before it. A script
 * reads the matrix and the version from the job's env (BMK-SURF-05), so `V="${KIT_VERSION}"` is read
 * with that env's value.
 */
function assignedValues(text, knownValues) {
    const values = { ...knownValues };
    for (const assignment of text.matchAll(SHELL_ASSIGNMENT)) {
        const variableName = assignment[1];
        const writtenValue = assignment[2];
        values[variableName] = expand(writtenValue, values);
    }
    return values;
}

/** A run's scripts as they run, its variables, and the files it copies into dist/ (`cp ... "dist/NAME"`). */
function distOf(run) {
    const texts = run.steps.map(({ step }) => interpolate(step.run ?? '', run.ctx));
    let values = { ...run.ctx.env };
    for (const text of texts) {
        values = assignedValues(text, values);
    }
    const copied = texts.flatMap((t) => [...t.matchAll(/\bcp\s[^\n]*?"dist\/([^"/*]+)"/g)].map((m) => expand(m[1], values)));
    return { texts, values, copied };
}
/** Whether a step runs the action actions/<name>, pinned to anything. */
const runsAction = (step, name) => typeof step.uses === 'string' && step.uses.startsWith(`actions/${name}@`);
/** A field of an action's inputs as the run gives it. */
const input = (step, field, run) => interpolate(String(step.with?.[field] ?? ''), run.ctx).trim();

/** The artifacts of the runs that hold a folder dist/ (path dist/* or dist), by name: the files their run copied there. */
export function distArtifacts(runs) {
    const out = new Map();
    for (const run of runs) {
        for (const { step } of run.steps) {
            if (runsAction(step, 'upload-artifact') && ['dist/*', 'dist'].includes(input(step, 'path', run))) out.set(input(step, 'name', run), distOf(run).copied);
        }
    }
    return out;
}

/** The files a simulated run gives the release: each `gh release upload` of a step that runs, `dist/*`
 * read as the files copied into dist/ and those an artifact of another run brings there. */
export function publishedFiles(runs) {
    const artifacts = distArtifacts(runs);
    const out = new Set();
    for (const run of runs) {
        const { texts, values, copied } = distOf(run);
        for (const { step } of run.steps) {
            if (runsAction(step, 'download-artifact') && input(step, 'path', run) === 'dist') copied.push(...(artifacts.get(input(step, 'name', run)) ?? []));
        }
        for (const t of texts) {
            for (const m of t.matchAll(/gh release upload "\$TAG" (.+?) (?:--repo "\$GITHUB_REPOSITORY" )?--clobber/g)) {
                for (const arg of m[1].match(/"[^"]*"|\S+/g)) {
                    const word = expand(arg.replace(/^"|"$/g, ''), values);
                    if (word === 'dist/*') copied.forEach((f) => out.add(f));
                    else out.add(word.split('/').pop());
                }
            }
        }
    }
    return [...out].sort();
}

/** The files the attestation steps that run name, by their file name. */
export function attestedFiles(runs) {
    const out = new Set();
    for (const run of runs) {
        for (const { step } of run.steps) {
            if (!attests(step)) continue;
            for (const line of interpolate(step.with?.['subject-path'] ?? '', run.ctx).split('\n')) if (line.trim()) out.add(line.trim().split('/').pop());
        }
    }
    return [...out].sort();
}

/** The files SHA256SUMS covers, as the sums job lists them (EXPECTED), its own name added. */
export function summedFiles(runs) {
    for (const run of runs) {
        for (const { step } of run.steps) {
            const text = interpolate(step.run ?? '', run.ctx);
            const m = /EXPECTED="([^"]+)"/.exec(text);
            if (m && /sha256sum \$EXPECTED > SHA256SUMS/.test(text)) {
                const values = assignedValues(text, run.ctx.env);
                return [...expand(m[1], values).split(/\s+/), 'SHA256SUMS'].sort();
            }
        }
    }
    return [];
}

/** The convention of a release's files (docs/RELEASING.md, web/download.mjs), for VERSION. */
export const CONVENTION_FILES = [
    `btc-migration-kit_${VERSION}_macos_universal.dmg`,
    `btc-migration-kit_${VERSION}_windows_x64-setup.exe`,
    `btc-migration-kit_${VERSION}_linux_amd64.AppImage`,
    `btc-migration-kit_${VERSION}_linux_amd64.deb`,
    `bmk-${VERSION}-aarch64-apple-darwin.tar.gz`,
    `bmk-${VERSION}-x86_64-apple-darwin.tar.gz`,
    `bmk-${VERSION}-x86_64-unknown-linux-gnu.tar.gz`,
    `bmk-${VERSION}-x86_64-pc-windows-msvc.zip`,
    'SHA256SUMS',
].sort();

/** The secrets of each route, as the workflow reads them. */
export const APPLE_SIGNING = ['APPLE_CERTIFICATE', 'APPLE_CERTIFICATE_PASSWORD', 'APPLE_SIGNING_IDENTITY'];
export const APPLE_NOTARY = ['APPLE_API_ISSUER', 'APPLE_API_KEY', 'APPLE_API_PRIVATE_KEY'];
const given = (names) => Object.fromEntries(names.map((n) => [n, `the ${n.toLowerCase()}`]));
/** The settings a test runs the workflow with: none, each route whole. */
export const SETTINGS = {
    none: {},
    apple: { secrets: given([...APPLE_SIGNING, ...APPLE_NOTARY]) },
    signpath: {
        secrets: given(['SIGNPATH_API_TOKEN']),
        vars: { WINDOWS_SIGNING: 'signpath', SIGNPATH_ORGANIZATION_ID: 'org', SIGNPATH_PROJECT_SLUG: 'btc-migration-kit', SIGNPATH_SIGNING_POLICY_SLUG: 'release-signing', SIGNPATH_WINDOW_CONFIGURATION_SLUG: 'window', SIGNPATH_CLI_CONFIGURATION_SLUG: 'cli' },
    },
    'artifact-signing': {
        secrets: given(['AZURE_TENANT_ID', 'AZURE_CLIENT_ID', 'AZURE_CLIENT_SECRET']),
        vars: { WINDOWS_SIGNING: 'artifact-signing', ARTIFACT_SIGNING_ENDPOINT: 'https://weu.codesigning.azure.net', ARTIFACT_SIGNING_ACCOUNT: 'account', ARTIFACT_SIGNING_PROFILE: 'profile' },
    },
};

// ---- The findings.

/** What is wrong with the workflow's text, one sentence each. */
export function releaseFindings(text) {
    let doc;
    try {
        doc = parseYaml(text);
    } catch (e) {
        return [`yaml: ${e.message}`];
    }
    const out = [];
    const jobs = Object.entries(doc.jobs ?? {});

    // pinned
    for (const ref of unpinnedActions(text)) out.push(`pinned: ${ref} is not pinned to a commit`);
    for (const m of text.matchAll(/^\s*(?:-\s+)?uses:\s*(\S+@[0-9a-f]{40})(.*)$/gm)) if (!/#\s*v\d/.test(m[2])) out.push(`pinned: ${m[1]} does not name its version in a comment`);

    // gated: every signing step under its route's condition, on its system, with nothing to run it otherwise
    for (const [id, job] of jobs) {
        for (const { index, step, family } of signingSteps(job)) {
            const name = `${id}: "${stepName(step, index)}"`;
            const terms = conjuncts(step.if);
            if (!terms) {
                out.push(`gated: ${name} signs without a condition that holds it to its settings`);
                continue;
            }
            const gates = terms.filter((t) => GATES[t]);
            if (gates.length === 0) out.push(`gated: ${name} signs without the condition of its route (${Object.keys(GATES).join(', ')})`);
            else if (family && gates.some((g) => GATES[g] !== family)) out.push(`gated: ${name} does the work of ${family} under the condition of another route`);
            if (family && !terms.some((t) => SYSTEMS[family].test(t))) out.push(`gated: ${name} is not kept to the system it signs for`);
            const text = `${step.run ?? ''}\n${Object.keys(step.env ?? {}).join(' ')}`;
            if (/notarytool|stapler|APPLE_API_/.test(text) && !(terms.includes("env.SIGN_MACOS == 'true'") && terms.includes("env.NOTARIZE_MACOS == 'true'"))) out.push(`gated: ${name} notarizes without both the signature's and the notarization's conditions`);
            if (/gh release (upload|delete-asset|create|edit)/.test(step.run ?? '')) out.push(`gated: ${name} changes the release's files: a signing step signs in place`);
        }
    }
    // the routes' conditions are made of their secrets, all of them
    for (const [id, job] of jobs) {
        for (const [flag, names] of [['SIGN_MACOS', APPLE_SIGNING], ['NOTARIZE_MACOS', APPLE_NOTARY]]) {
            const expr = job.env?.[flag];
            if (expr === undefined) continue;
            const holds = (secrets) => interpolate(expr, { secrets }) === 'true';
            if (!holds(given(names))) out.push(`gated: ${id}'s ${flag} does not hold with all of ${names.join(', ')}`);
            for (const missing of names) if (holds(given(names.filter((x) => x !== missing)))) out.push(`gated: ${id}'s ${flag} holds without ${missing}`);
        }
    }
    // no signing secret given to every step
    for (const [where, env] of [['the workflow', doc.env], ...jobs.map(([id, job]) => [`the job ${id}`, job.env])]) {
        for (const [k, v] of Object.entries(env ?? {})) for (const m of String(v).matchAll(SECRET_VALUE)) if (m[1] !== 'GITHUB_TOKEN') out.push(`gated: ${where} gives the secret ${m[1]} to every step (${k})`);
    }

    // simulated runs: no signing setting, then each route whole
    for (const [label, settings] of Object.entries(SETTINGS)) {
        let runs;
        try {
            runs = simulate(doc, settings);
        } catch (e) {
            out.push(`simulate: ${label}: ${e.message}`);
            continue;
        }
        const route = label === 'none' ? null : label === 'apple' ? 'apple' : 'windows';
        for (const run of runs) {
            const signing = new Set(signingSteps(run.job).map((s) => s.index));
            for (const { step, index } of run.steps) {
                if (!signing.has(index)) continue;
                const family = familyOf(step) ?? familyByOutput(run.job.steps, index);
                const name = `${run.id} (${run.os}): "${stepName(step, index)}"`;
                if (route === null) out.push(`neutral: with no signing setting, ${name} runs`);
                else if (family !== route) out.push(`gated: with the ${label} settings, ${name} runs`);
                else if ((family === 'apple' && run.os !== 'macOS') || (family === 'windows' && run.os !== 'Windows')) out.push(`gated: with the ${label} settings, ${name} runs on ${run.os}`);
            }
        }
        const published = publishedFiles(runs);
        const attested = attestedFiles(runs);
        for (const f of published) if (!attested.includes(f)) out.push(`attested: with ${label === 'none' ? 'no signing setting' : `the ${label} settings`}, ${f} is published without an attestation`);
        const summed = summedFiles(runs);
        for (const f of published) if (!summed.includes(f)) out.push(`attested: ${f} is published but not in SHA256SUMS`);
        if (label === 'none' && published.join() !== CONVENTION_FILES.join()) out.push(`neutral: with no signing setting, the release receives ${published.join(', ')}; the convention is ${CONVENTION_FILES.join(', ')}`);
    }

    // the attestation: after every job that attaches a file, after SHA256SUMS, before the publication
    const uploads = jobs.filter(([, job]) => (job.steps ?? []).some((s) => /gh release upload/.test(s.run ?? ''))).map(([id]) => id);
    const attesting = jobs.filter(([, job]) => (job.steps ?? []).some(attests));
    if (attesting.length === 0) out.push('attested: no step attests the provenance of the release');
    for (const [id, job] of attesting) {
        const needs = [job.needs ?? []].flat();
        for (const u of uploads) if (u !== id && !needs.includes(u)) out.push(`attested: ${id} attests without waiting for ${u}, which attaches files`);
        const steps = job.steps ?? [];
        const at = steps.findIndex(attests);
        const sums = steps.findIndex((s) => /> SHA256SUMS/.test(s.run ?? ''));
        const publish = steps.findIndex((s) => /--draft=false/.test(s.run ?? ''));
        if (sums >= 0 && at < sums) out.push(`attested: ${id} attests before it writes SHA256SUMS`);
        if (publish >= 0 && at > publish) out.push(`attested: ${id} publishes the release before it attests`);
    }

    out.push(...isolationFindings(doc));
    out.push(...checkoutFindings(doc));
    out.push(...permissionFindings(doc));
    return out;
}

/** What each job's token may do, against what it needs. */
export function permissionFindings(doc) {
    const out = [];
    const top = doc.permissions;
    const readOnly = (p) => p && typeof p === 'object' && Object.values(p).every((v) => v === 'read' || v === 'none');
    if (top === undefined || top === null) out.push('permissions: the workflow leaves its permissions to the repository default');
    else if (!readOnly(top)) out.push(`permissions: the workflow grants ${typeof top === 'string' ? top : JSON.stringify(top)} to every job`);
    for (const [id, job] of Object.entries(doc.jobs ?? {})) {
        const p = job.permissions;
        if (p === undefined || p === null) continue;
        if (typeof p === 'string') {
            out.push(`permissions: ${id} asks ${p}`);
            continue;
        }
        const steps = job.steps ?? [];
        const writesRelease = steps.some((s) => /gh release (create|upload|edit|delete-asset)/.test(s.run ?? ''));
        const signpath = steps.some((s) => /^signpath\//i.test(s.uses ?? ''));
        const attesting = steps.some(attests);
        for (const [k, v] of Object.entries(p)) {
            if (v === 'none') continue;
            const ok =
                (k === 'contents' && (v === 'read' || (v === 'write' && writesRelease))) ||
                (k === 'actions' && v === 'read' && signpath) ||
                ((k === 'id-token' || k === 'attestations') && v === 'write' && attesting);
            if (!ok) out.push(`permissions: ${id} asks ${k}: ${v}, which it does not need`);
        }
        if (attesting && (p['id-token'] !== 'write' || p.attestations !== 'write')) out.push(`permissions: ${id} attests without id-token: write and attestations: write`);
    }
    return out;
}

export const readWorkflow = (root = ROOT) => readFileSync(join(root, RELEASE_WORKFLOW), 'utf8');

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    const found = releaseFindings(readWorkflow());
    for (const f of found) console.error(`release-signing: ${f}`);
    if (found.length === 0) console.log(`release-signing: ${RELEASE_WORKFLOW}: every file attested, every signing step under its settings, no secret and no token that writes where code compiles, every checkout on the tag, the release unchanged without them, the actions pinned, the permissions as needed`);
    process.exit(found.length === 0 ? 0 : 1);
}
