// The maintainer's two signatures of a release's SHA256SUMS, made on the maintainer's own machine
// with the two minisign keys that never touch GitHub (docs/RELEASING.md). Once the release workflow
// has attached SHA256SUMS:
//
//   node scripts/sign-sums.mjs vX.Y.Z [--secret-key PATH] [--secret-key2 PATH] [--no-upload]
//
// 1. the two public keys the repository publishes must be there, committed and of their kind:
//    keys/minisign.pub, an Ed25519 key, and keys/minisign2.pub, an SLH-DSA key (hash-based
//    signatures); a key the repository does not publish signs nothing;
// 2. minisign is 2.0 or later (the first to sign with SLH-DSA);
// 3. the release's SHA256SUMS is downloaded (gh) into a temporary folder and read: one line per file
//    of the convention at the tag's version, `<sha256>  <name>`, and nothing else;
// 4. minisign signs it twice, with the trusted comment "btc-migration-kit X.Y.Z SHA256SUMS, signed
//    by the maintainer" (the form of 0.1.2's, the first release signed), asking for each key's
//    password itself (the script never reads, keeps or prints one): with the Ed25519 key in the
//    legacy format (-l), SHA256SUMS.minisig, which every minisign reads, 0.11 included; with the
//    SLH-DSA key, SHA256SUMS.minisig2, which minisign 2.0 and later read;
// 5. each signature is checked against its public key by minisign, its trusted comment read back;
//    SHA256SUMS.minisig is checked once more the way minisign 0.11 does, by this script (Ed25519 of
//    node:crypto): its format, its key, the sums, the trusted comment;
// 6. both are attached to the release together (gh), unless --no-upload.
//
// Nothing is sent but the two signatures, and only once both passed step 5: one without the other is
// never attached. The release workflow takes both off the release when it writes SHA256SUMS again:
// sign again after such a run. A person checks a download with
//   minisign -Vm SHA256SUMS -p minisign.pub
// and, with minisign 2.0 or later,
//   minisign -Vm SHA256SUMS -x SHA256SUMS.minisig2 -p minisign2.pub

import { spawnSync } from 'node:child_process';
import { createHash, createPublicKey, verify } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { offeredFiles, SUMS } from '../web/download.mjs';

export const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)));
export const REPO = 'btcmigrationkit/btc-migration-kit';
export const TAG = /^v(\d+\.\d+\.\d+)$/;
export const USAGE = 'usage: node scripts/sign-sums.mjs vX.Y.Z [--secret-key PATH] [--secret-key2 PATH] [--no-upload]';

/**
 * The two keys, in the order they sign. `publicKey` is where the repository publishes the key,
 * `signature` the file attached to the release, `option` the option that names the secret key (else
 * minisign's own default), `sign` minisign's options for this kind, `comment` the first line of the
 * public key file, `algorithm` the two bytes the key and its signatures start with, `line` the form of
 * the key's line.
 */
export const CLASSIC = {
    name: 'Ed25519',
    publicKey: 'keys/minisign.pub',
    signature: `${SUMS}.minisig`,
    option: '--secret-key',
    sign: ['-l'],
    comment: 'minisign public key',
    algorithm: 'Ed',
    line: /^RW[A-Za-z0-9+/]{54}$/,
};
export const SLH_DSA = {
    name: 'SLH-DSA',
    publicKey: 'keys/minisign2.pub',
    signature: `${SUMS}.minisig2`,
    option: '--secret-key2',
    sign: [],
    comment: 'minisign2 public key',
    algorithm: 'SL',
    line: /^U0[A-Za-z0-9+/]{54}$/,
};
export const KEYS = [CLASSIC, SLH_DSA];
/** The first minisign that signs with SLH-DSA. */
export const MINISIGN_MAJOR = 2;

/**
 * The trusted comment of both signatures, for a version (`0.1.2`, without the v of the tag): minisign
 * signs it with the file, and prints it on a check. The form of 0.1.2's, the first release signed.
 */
export const trustedComment = (version) => `btc-migration-kit ${version} ${SUMS}, signed by the maintainer`;

/** The command line, read: { tag, version, secretKeys: { [option]: path }, upload }; throws the usage on anything else. */
export function parseArgs(argv) {
    const out = { tag: null, version: null, secretKeys: {}, upload: true };
    const options = KEYS.map((k) => k.option);
    for (let k = 0; k < argv.length; k++) {
        const a = argv[k];
        if (a === '--no-upload') out.upload = false;
        else if (options.includes(a) && !(a in out.secretKeys) && argv[k + 1] && !argv[k + 1].startsWith('--')) out.secretKeys[a] = argv[++k];
        else if (!a.startsWith('--') && out.tag === null) out.tag = a;
        else throw new Error(`${USAGE} (not understood: ${a})`);
    }
    const m = TAG.exec(out.tag ?? '');
    if (!m) throw new Error(`${USAGE} (the tag is a version: v0.1.2, not ${out.tag ?? 'nothing'})`);
    out.version = m[1];
    return out;
}

/** A key's identifier as minisign prints it: its 8 bytes, little-endian, in upper-case hex. */
export const keyId = (bytes) => Buffer.from(bytes).reverse().toString('hex').toUpperCase();

/**
 * What is wrong with a minisign public key file of `key`'s kind: a line "untrusted comment: <kind's
 * comment> <key id>", then the key (two bytes of its algorithm, its 8-byte identifier, 32 bytes), the
 * identifier of the comment being the key's.
 */
export function publicKeyFaults(text, key = CLASSIC) {
    const lines = text.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
    const comment = lines.length === 2 ? new RegExp(`^untrusted comment: ${key.comment} ([0-9A-F]{16})$`).exec(lines[0]) : null;
    const bytes = comment && key.line.test(lines[1]) ? Buffer.from(lines[1], 'base64') : null;
    if (!bytes || bytes.length !== 42 || bytes.subarray(0, 2).toString('latin1') !== key.algorithm) {
        return [`${key.publicKey} is not a minisign ${key.name} public key (a line "untrusted comment: ${key.comment} <key id>", then the key, ${key.line.source.slice(1, 3)} and 54 characters of base64)`];
    }
    if (keyId(bytes.subarray(2, 10)) !== comment[1]) return [`${key.publicKey} names the key ${comment[1]} in its comment, but holds the key ${keyId(bytes.subarray(2, 10))}`];
    return [];
}

/** The identifier of a public key file's key, once publicKeyFaults found nothing. */
export const publicKeyId = (text) => keyId(Buffer.from(text.replace(/\r\n/g, '\n').split('\n')[1], 'base64').subarray(2, 10));

/**
 * What is wrong with a signature in minisign's classic format, checked as minisign 0.11 checks it:
 * four lines (untrusted comment, signature, trusted comment, global signature); the signature `Ed`
 * (of the file) or `ED` (of its BLAKE2b-512), by the key of `publicKeyText`, over `data`; the global
 * signature over the signature and the trusted comment, which must be `comment`.
 */
export function classicSignatureFaults(signatureText, publicKeyText, data, comment) {
    const lines = signatureText.replace(/\r\n/g, '\n').replace(/\n$/, '').split('\n');
    const b64 = /^[A-Za-z0-9+/]+={0,2}$/;
    if (lines.length !== 4 || !lines[0].startsWith('untrusted comment: ') || !lines[2].startsWith('trusted comment: ') || !b64.test(lines[1]) || !b64.test(lines[3])) {
        return [`${CLASSIC.signature} is not a signature in minisign's classic format (untrusted comment, signature, trusted comment, global signature)`];
    }
    const sig = Buffer.from(lines[1], 'base64');
    const global = Buffer.from(lines[3], 'base64');
    const algorithm = sig.subarray(0, 2).toString('latin1');
    if (sig.length !== 74 || global.length !== 64 || !['Ed', 'ED'].includes(algorithm)) {
        return [`${CLASSIC.signature} is not in minisign's classic format (Ed or ED, then the key id and 64 bytes): minisign 0.11 cannot read it`];
    }
    if (publicKeyFaults(publicKeyText, CLASSIC).length) return [`${CLASSIC.publicKey} is not the classic key that ${CLASSIC.signature} is checked against`];
    const pk = Buffer.from(publicKeyText.replace(/\r\n/g, '\n').split('\n')[1], 'base64');
    if (!sig.subarray(2, 10).equals(pk.subarray(2, 10))) return [`${CLASSIC.signature} is signed by the key ${keyId(sig.subarray(2, 10))}, not by ${CLASSIC.publicKey} (${keyId(pk.subarray(2, 10))})`];
    const key = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), pk.subarray(10)]), format: 'der', type: 'spki' });
    const message = algorithm === 'ED' ? createHash('blake2b512').update(data).digest() : data;
    if (!verify(null, message, key, sig.subarray(10))) return [`${CLASSIC.signature} does not verify against ${CLASSIC.publicKey} for these sums`];
    const trusted = lines[2].slice('trusted comment: '.length);
    if (!verify(null, Buffer.concat([sig.subarray(10), Buffer.from(trusted, 'utf8')]), key, global)) return [`the trusted comment of ${CLASSIC.signature} is not the one its key signed`];
    if (trusted !== comment) return [`the trusted comment of ${CLASSIC.signature} is "${trusted}", not "${comment}"`];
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

/** minisign's major version from what `minisign -v` prints ("minisign 2.0.1"), or null. */
export const minisignMajor = (printed) => {
    const m = /\bminisign (\d+)\.\d+/.exec(printed);
    return m ? Number(m[1]) : null;
};

/**
 * The commands, in order: download, then for each key its signature, then for each key its check,
 * then one upload of both. Each is [program, args]. `publicKeys` maps a key's publicKey to its path.
 */
export function commands({ tag, version, dir, secretKeys = {}, publicKeys, upload }) {
    const sums = join(dir, SUMS);
    const out = [['gh', ['release', 'download', tag, '--repo', REPO, '--pattern', SUMS, '--dir', dir]]];
    for (const key of KEYS) {
        const secret = secretKeys[key.option];
        out.push(['minisign', ['-S', ...key.sign, ...(secret ? ['-s', secret] : []), '-m', sums, '-x', join(dir, key.signature), '-t', trustedComment(version)]]);
    }
    for (const key of KEYS) out.push(['minisign', ['-V', '-p', publicKeys[key.publicKey], '-m', sums, '-x', join(dir, key.signature)]]);
    if (upload) out.push(['gh', ['release', 'upload', tag, ...KEYS.map((key) => join(dir, key.signature)), '--repo', REPO, '--clobber']]);
    return out;
}

/** Runs a program: minisign's signing talks to the terminal (its password), the others are read. */
function runProgram(program, args, { interactive = false } = {}) {
    const r = spawnSync(program, args, { encoding: 'utf8', stdio: interactive ? 'inherit' : ['ignore', 'pipe', 'pipe'] });
    return { status: r.error ? 127 : r.status, stdout: r.stdout ?? '', stderr: r.error ? String(r.error.message) : (r.stderr ?? '') };
}

const isTracked = (root, file) => spawnSync('git', ['-C', root, 'ls-files', '--error-unmatch', file], { stdio: 'ignore' }).status === 0;

/**
 * The whole signature, step by step; `io` replaces the machine for a test (root, run, exists, read,
 * readBytes, tracked, tempDir, log, error). Returns 0 once both are signed, checked (and attached),
 * 1 on a refusal, each one said.
 */
export function main(argv, io = {}) {
    const root = io.root ?? ROOT;
    const run = io.run ?? runProgram;
    const exists = io.exists ?? existsSync;
    const read = io.read ?? ((p) => readFileSync(p, 'utf8'));
    const readBytes = io.readBytes ?? ((p) => readFileSync(p));
    const tracked = io.tracked ?? ((f) => isTracked(root, f));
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
    const publicKeys = Object.fromEntries(KEYS.map((key) => [key.publicKey, join(root, key.publicKey)]));
    for (const key of KEYS) {
        const at = publicKeys[key.publicKey];
        if (!exists(at)) return fail(`${key.publicKey} is not in the repository: the maintainer creates the ${key.name} key first and commits its public half (docs/RELEASING.md); nothing is signed until both keys are there`);
        if (!tracked(key.publicKey)) return fail(`${key.publicKey} is not committed: a key the repository does not publish signs nothing`);
        const faults = publicKeyFaults(read(at), key);
        if (faults.length) return fail(faults.join('; '));
    }
    const version = run('minisign', ['-v']);
    if (version.status !== 0) return fail('minisign is not installed (https://jedisct1.github.io/minisign/; brew install minisign)');
    const major = minisignMajor(`${version.stdout}\n${version.stderr}`);
    if (major === null || major < MINISIGN_MAJOR) return fail(`minisign ${MINISIGN_MAJOR}.0 or later is needed to sign with SLH-DSA; this one says "${`${version.stdout}${version.stderr}`.trim()}"`);

    const dir = (io.tempDir ?? (() => mkdtempSync(join(tmpdir(), 'bmk-sign-sums-'))))();
    try {
        const all = commands({ ...args, dir, publicKeys });
        const download = all[0];
        const signs = all.slice(1, 1 + KEYS.length);
        const checks = all.slice(1 + KEYS.length, 1 + 2 * KEYS.length);
        const upload = all[1 + 2 * KEYS.length];
        if (run(...download).status !== 0) return fail(`${SUMS} of ${args.tag} could not be downloaded: is the release made, and gh signed in?`);
        const sumsPath = join(dir, SUMS);
        const faults = sumsFaults(read(sumsPath), args.version);
        if (faults.length) return fail(`${SUMS} of ${args.tag} is refused: ${faults.join('; ')}`);
        log(read(sumsPath).trimEnd());
        for (const [k, key] of KEYS.entries()) {
            log(`minisign signs with the ${key.name} key (${key.publicKey}); it asks for that key's password`);
            if (run(signs[k][0], signs[k][1], { interactive: true }).status !== 0) return fail(`minisign did not sign with the ${key.name} key (the key, or its password): nothing is attached`);
        }
        for (const [k, key] of KEYS.entries()) {
            const checked = run(...checks[k]);
            if (checked.status !== 0) return fail(`${key.signature} does not verify against ${key.publicKey}: was it made with another key? Nothing is attached`);
            if (!`${checked.stdout}\n${checked.stderr}`.includes(`Trusted comment: ${trustedComment(args.version)}`)) return fail(`the trusted comment of ${key.signature} is not "${trustedComment(args.version)}": nothing is attached`);
        }
        const classic = classicSignatureFaults(read(join(dir, CLASSIC.signature)), read(publicKeys[CLASSIC.publicKey]), readBytes(sumsPath), trustedComment(args.version));
        if (classic.length) return fail(`${classic.join('; ')}: nothing is attached`);
        for (const key of KEYS) log(`${key.signature}: signed and checked against ${key.publicKey} (${key.name}, ${publicKeyId(read(publicKeys[key.publicKey]))})`);
        if (!upload) {
            log(`--no-upload: ${KEYS.map((key) => join(dir, key.signature)).join(' and ')} are left for you, not attached`);
            return 0;
        }
        if (run(...upload).status !== 0) return fail(`${KEYS.map((key) => key.signature).join(' and ')} could not be attached to ${args.tag}`);
        log(`${KEYS.map((key) => key.signature).join(' and ')} attached to ${args.tag}. To check a download: minisign -Vm ${SUMS} -p minisign.pub; with minisign 2.0 or later, minisign -Vm ${SUMS} -x ${SLH_DSA.signature} -p minisign2.pub`);
        return 0;
    } finally {
        if (!io.tempDir && args.upload) rmSync(dir, { recursive: true, force: true });
    }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exit(main(process.argv.slice(2)));
