// The maintainer's signature of a release's SHA256SUMS, made on the maintainer's own machine with the
// minisign key kept offline (docs/RELEASING.md). Once the release workflow has attached SHA256SUMS:
//
//   node scripts/sign-sums.mjs vX.Y.Z [--secret-key PATH] [--no-upload]
//
// 1. the public key the repository publishes, keys/minisign.pub, must be there and committed: a key
//    the repository does not publish signs nothing;
// 2. the release's SHA256SUMS is downloaded (gh) into a temporary folder and read: one line per file
//    of the convention at the tag's version, `<sha256>  <name>`, and nothing else;
// 3. minisign signs it with the secret key (the default of minisign, or --secret-key), asking for its
//    password itself, with a trusted comment that names the tag;
// 4. the signature is checked against keys/minisign.pub, its trusted comment read back;
// 5. SHA256SUMS.minisig is attached to the release (gh), unless --no-upload.
//
// Nothing is sent but SHA256SUMS.minisig, and only once step 4 passed. The release workflow takes a
// SHA256SUMS.minisig off the release when it writes SHA256SUMS again: sign again after such a run.
// A person checks a download with: minisign -Vm SHA256SUMS -p minisign.pub

import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { offeredFiles, SUMS } from '../web/download.mjs';

export const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
export const REPO = 'btcmigrationkit/btc-migration-kit';
/** Where the repository publishes the public key, relative to its root. */
export const PUBLIC_KEY = 'keys/minisign.pub';
export const SIGNATURE = `${SUMS}.minisig`;
export const TAG = /^v(\d+\.\d+\.\d+)$/;
export const USAGE = 'usage: node scripts/sign-sums.mjs vX.Y.Z [--secret-key PATH] [--no-upload]';

/** The trusted comment of the signature: minisign signs it with the file, and prints it on a check. */
export const trustedComment = (tag) => `btc-migration-kit ${tag} ${SUMS}`;

/** The command line, read: { tag, version, secretKey, upload }; throws the usage on anything else. */
export function parseArgs(argv) {
    const out = { tag: null, version: null, secretKey: null, upload: true };
    for (let k = 0; k < argv.length; k++) {
        const a = argv[k];
        if (a === '--no-upload') out.upload = false;
        else if (a === '--secret-key' && argv[k + 1] && !argv[k + 1].startsWith('--')) out.secretKey = argv[++k];
        else if (!a.startsWith('--') && out.tag === null) out.tag = a;
        else throw new Error(`${USAGE} (not understood: ${a})`);
    }
    const m = TAG.exec(out.tag ?? '');
    if (!m) throw new Error(`${USAGE} (the tag is a version: v0.1.2, not ${out.tag ?? 'nothing'})`);
    out.version = m[1];
    return out;
}

/** What is wrong with a minisign public key file: it has a comment line, then the key ("RW", 56 characters of base64). */
export function publicKeyFaults(text) {
    const lines = text.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
    if (lines.length !== 2 || !lines[0].startsWith('untrusted comment: ') || !/^RW[A-Za-z0-9+/]{54}$/.test(lines[1])) {
        return [`${PUBLIC_KEY} is not a minisign public key (a line "untrusted comment: ...", then the key, RW and 54 characters of base64)`];
    }
    return [];
}

/** What is wrong with the sums of a release: each line `<64 hex>  <name>`, the names those of the convention at `version`, each once. */
export function sumsFaults(text, version) {
    const out = [];
    if (!text.endsWith('\n')) out.push(`${SUMS} does not end with a new line`);
    const expected = offeredFiles(version).filter((f) => f !== SUMS);
    const seen = [];
    text.replace(/\n$/, '').split('\n').forEach((line, k) => {
        const m = /^([0-9a-f]{64}) {2}(\S+)$/.exec(line);
        if (!m) out.push(`${SUMS}, line ${k + 1}, is not "<sha256>  <name>": ${line.slice(0, 80)}`);
        else if (!expected.includes(m[2])) out.push(`${SUMS} names ${m[2]}, which is not a file of the release ${version}`);
        else if (seen.includes(m[2])) out.push(`${SUMS} names ${m[2]} twice`);
        else seen.push(m[2]);
    });
    for (const f of expected) if (!seen.includes(f)) out.push(`${SUMS} does not name ${f}`);
    return out;
}

/** The commands, in order: download, sign, check, attach. Each is [program, args]. */
export function commands({ tag, dir, secretKey, publicKey, upload }) {
    const sums = join(dir, SUMS);
    const sig = join(dir, SIGNATURE);
    const out = [
        ['gh', ['release', 'download', tag, '--repo', REPO, '--pattern', SUMS, '--dir', dir]],
        ['minisign', ['-S', ...(secretKey ? ['-s', secretKey] : []), '-m', sums, '-x', sig, '-t', trustedComment(tag)]],
        ['minisign', ['-V', '-p', publicKey, '-m', sums, '-x', sig]],
    ];
    if (upload) out.push(['gh', ['release', 'upload', tag, sig, '--repo', REPO, '--clobber']]);
    return out;
}

/** Runs a program: minisign's signing talks to the terminal (its password), the others are read. */
function runProgram(program, args, { interactive = false } = {}) {
    const r = spawnSync(program, args, { encoding: 'utf8', stdio: interactive ? 'inherit' : ['ignore', 'pipe', 'pipe'] });
    return { status: r.error ? 127 : r.status, stdout: r.stdout ?? '', stderr: r.error ? String(r.error.message) : (r.stderr ?? '') };
}

const isTracked = (root, file) => spawnSync('git', ['-C', root, 'ls-files', '--error-unmatch', file], { stdio: 'ignore' }).status === 0;

/**
 * The whole signature, step by step; `io` replaces the machine for a test (run, exists, read,
 * tracked, tempDir, log). Returns 0 once signed (and attached), 1 on a refusal, each one said.
 */
export function main(argv, io = {}) {
    const run = io.run ?? runProgram;
    const exists = io.exists ?? existsSync;
    const read = io.read ?? ((p) => readFileSync(p, 'utf8'));
    const tracked = io.tracked ?? ((f) => isTracked(ROOT, f));
    const log = io.log ?? ((s) => console.log(s));
    const fail = (s) => {
        (io.error ?? ((x) => console.error(x)))(`sign-sums: ${s}`);
        return 1;
    };
    let args;
    try {
        args = parseArgs(argv);
    } catch (e) {
        return fail(e.message);
    }
    const publicKey = join(ROOT, PUBLIC_KEY);
    if (!exists(publicKey)) return fail(`${PUBLIC_KEY} is not in the repository: the maintainer creates the key first, offline, and commits its public half (docs/RELEASING.md); nothing is signed until then`);
    if (!tracked(PUBLIC_KEY)) return fail(`${PUBLIC_KEY} is not committed: a key the repository does not publish signs nothing`);
    const keyFaults = publicKeyFaults(read(publicKey));
    if (keyFaults.length) return fail(keyFaults.join('; '));
    if (run('minisign', ['-v']).status !== 0) return fail('minisign is not installed (https://jedisct1.github.io/minisign/; brew install minisign, apt install minisign)');

    const dir = (io.tempDir ?? (() => mkdtempSync(join(tmpdir(), 'bmk-sign-sums-'))))();
    try {
        const [download, sign, check, upload] = commands({ ...args, dir, publicKey });
        if (run(...download).status !== 0) return fail(`${SUMS} of ${args.tag} could not be downloaded: is the release made, and gh signed in?`);
        const faults = sumsFaults(read(join(dir, SUMS)), args.version);
        if (faults.length) return fail(`${SUMS} of ${args.tag} is refused: ${faults.join('; ')}`);
        log(read(join(dir, SUMS)).trimEnd());
        if (run(sign[0], sign[1], { interactive: true }).status !== 0) return fail('minisign did not sign (the key, or its password)');
        const checked = run(...check);
        if (checked.status !== 0) return fail(`the signature does not verify against ${PUBLIC_KEY}: was it made with another key? Nothing is attached`);
        if (!`${checked.stdout}\n${checked.stderr}`.includes(`Trusted comment: ${trustedComment(args.tag)}`)) return fail(`the signature's trusted comment is not "${trustedComment(args.tag)}": nothing is attached`);
        log(`${SIGNATURE}: signed and checked against ${PUBLIC_KEY}`);
        if (!upload) {
            log(`--no-upload: ${join(dir, SIGNATURE)} is left for you, not attached`);
            return 0;
        }
        if (run(...upload).status !== 0) return fail(`${SIGNATURE} could not be attached to ${args.tag}`);
        log(`${SIGNATURE} attached to ${args.tag}. To check a download: minisign -Vm ${SUMS} -p minisign.pub`);
        return 0;
    } finally {
        if (!io.tempDir && args.upload) rmSync(dir, { recursive: true, force: true });
    }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exit(main(process.argv.slice(2)));
