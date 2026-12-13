// Proofs of scripts/sign-sums.mjs, the maintainer's two signatures of a release's SHA256SUMS
// (node --test scripts/sign-sums.test.mjs, step `repo` of scripts/ci.sh). Five classes. The machine
// is replaced by a recorder: no key of the maintainer is read, no gh is run, nothing is sent. One
// proof runs the real minisign 2 where it is installed, with keys made for it and thrown away.
//
//   PASSING   the sums of 0.1.1 as published are read without a fault; the two keys the repository
//             publishes are read as their kinds; the classic signature of 0.1.2, the first release
//             signed, is read as minisign 0.11 reads it, with the comment the script writes; with both committed, the script downloads, signs
//             with the Ed25519 key (classic format) then the SLH-DSA key, checks each, checks the
//             classic one as minisign 0.11 does, then attaches both at once; a classic signature made
//             as minisign 0.11 makes it is accepted; the real minisign 2 gives what the script expects;
//   BREAKING  a key missing, not committed, not a minisign key or of the other kind (an RW key given as
//             minisign2.pub), no minisign or a minisign before 2.0, a failed download, sums of another
//             release or altered, an SLH-DSA signature without the classic one, a classic signature in
//             minisign 2's own format, of another key, of other sums or another comment, a bad
//             command line: each refused, and nothing attached;
//   NEUTRAL   --no-upload signs and checks and attaches nothing; each secret key's path goes to its
//             own signing alone, and without one minisign keeps its default; the passwords stay
//             between minisign and the terminal; the sums are only read;
//   INVERSE   what each key signs is checked back with the same kind's published key on the same
//             files; a classic signature verifies with its key and with no other; the workflow takes
//             both signatures off when it writes the sums again;
//   DERIVED   the names the script accepts are the ones the workflow sums and the site offers; the
//             signatures' names are the ones the workflow takes off; keys/ and the documents say
//             that both keys exist, with their identifiers, and write each key out in full.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
    CLASSIC, KEYS, MINISIGN_MAJOR, REPO, ROOT, SLH_DSA, USAGE, classicSignatureFaults, commands, keyId, main, minisignMajor, parseArgs, publicKeyFaults, publicKeyId, sumsFaults, trustedComment,
} from './sign-sums.mjs';
import { CONVENTION_FILES, VERSION, parseYaml, readWorkflow, simulate, summedFiles } from './release-signing.mjs';
import { offeredFiles, REPO as SITE_REPO } from '../web/download.mjs';

/** SHA256SUMS of the release 0.1.1, as it is attached to the release. */
const SUMS_011 = `d755161a0039feef99dfd8cc710af7e972310906b105a9db55464b531d08ca89  btc-migration-kit_0.1.1_macos_universal.dmg
dfe855fe171744b3d2b24435190d4767aaaea05345ffbb2eef750b2bf619ea7a  btc-migration-kit_0.1.1_windows_x64-setup.exe
0530f6f31dd726687d2644354f0d7fcba77f04647bdd6ec1d29a60273a30c088  btc-migration-kit_0.1.1_linux_amd64.AppImage
1264d45bc0182afea713d4c4e640d4a15e8ac885359f18f488233ba143af16c5  btc-migration-kit_0.1.1_linux_amd64.deb
2bc1c1d47dc03fa6d8b716ae8ffef821fa60871b760d75fa0e6d7ffa7c546374  bmk-0.1.1-aarch64-apple-darwin.tar.gz
236bd527c2fb0bab20f808eae0f7431ebc2c4dcf062599e0d843c18a9d35c076  bmk-0.1.1-x86_64-apple-darwin.tar.gz
2ddb6c32dc1c6dc5affb4dbf8fe8e4137e6c911cf78d52f22f04a197095ec089  bmk-0.1.1-x86_64-unknown-linux-gnu.tar.gz
e058f7baaca2c542cf822cca0870d949ba98f9c9d6439a8c6bc59bf7dcb7d2c7  bmk-0.1.1-x86_64-pc-windows-msvc.zip
`;
/** SHA256SUMS of the release 0.1.2, the first signed, and its classic signature, as attached to the release. */
const SUMS_012 = `3af92dca3c0b8f5347a2f59c83e010d86614a9e99fa71ea651789e1758ba6e58  btc-migration-kit_0.1.2_macos_universal.dmg
4f84f6a959d9c6b0cd28a6a915322d41e33f6e18ce5c5256c4e0182a4e8916ce  btc-migration-kit_0.1.2_windows_x64-setup.exe
eaccfda2ff97c0818c4827b69421a8f56efc4a30244be4e8ff62a6dbdcd819da  btc-migration-kit_0.1.2_linux_amd64.AppImage
56bf50cb70de0ce289da6825dfe668154ed016c091210361ae968460a2dddf2b  btc-migration-kit_0.1.2_linux_amd64.deb
79ec407c1f0a31dfdd2db15e840450d32fea39c12019af86c94b398537175fdf  bmk-0.1.2-aarch64-apple-darwin.tar.gz
72fb220c9e2b92e55c97944a3be0496858f326f97b556c9056ed1549dcc2ad7a  bmk-0.1.2-x86_64-apple-darwin.tar.gz
1c4a25d60b2df4058b1220264aab676cd80f0484d393500b3edf0cc496512900  bmk-0.1.2-x86_64-unknown-linux-gnu.tar.gz
c32c72fec137e85e5c30807f816208a1f1e6d5f36802540496327971bc480af7  bmk-0.1.2-x86_64-pc-windows-msvc.zip
`;
const SIGNATURE_012 = `untrusted comment: signature from minisign secret key
RWT/AdJ67qUhm+lx/jMeB2Hj9VUSKZdol4WzOjLhED3zfYpREAh/Ln19+j3NaiohFxiPybeRMxZ5uiioh9mlgCz/9CvwAMlFUAw=
trusted comment: btc-migration-kit 0.1.2 SHA256SUMS, signed by the maintainer
EaEM8ONzqDUIvyYM3fbBLzQ9yQZSrHOaRxLZV0m0y221ESMh733L3+XniucXEtNnc9zAG+Mi7aaNQfplDuGXBQ==
`;
const DIR = '/tmp/sign-sums-test';
/** The two maintainer keys, as the repository publishes them. */
const PUBLISHED = { classic: ['9B21A5EE7AD201FF', 'RWT/AdJ67qUhm0xBYJq26xuaUghOyF8ECdedCD3XwX0YSh6zF8l98h7j'], slh: ['3122616FB16070E1', 'U0zhcGCxb2EiMao8mdrKKUKdVSLf979E0eqCZqhwZ52mMeCWRoYLnxb0'] };

/** An Ed25519 key pair of the test, written as minisign writes a public key. */
function edKey() {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const id = randomBytes(8);
    const raw = Buffer.from(publicKey.export({ format: 'jwk' }).x, 'base64url');
    return { privateKey, id, text: `untrusted comment: minisign public key ${keyId(id)}\n${Buffer.concat([Buffer.from('Ed'), id, raw]).toString('base64')}\n` };
}
/** An SLH-DSA public key file of minisign 2's form, made up: no secret key goes with it. */
function slhKey() {
    const id = randomBytes(8);
    return `untrusted comment: minisign2 public key ${keyId(id)}\n${Buffer.concat([Buffer.from('SL'), id, randomBytes(32)]).toString('base64')}\n`;
}
/** A signature in minisign's classic format, made as minisign 0.11 makes it (`ED`: of the BLAKE2b-512). */
function classicSign(key, data, comment, algorithm = 'Ed') {
    const message = algorithm === 'ED' ? createHash('blake2b512').update(data).digest() : data;
    const sig = sign(null, message, key.privateKey);
    const global = sign(null, Buffer.concat([sig, Buffer.from(comment)]), key.privateKey);
    return `untrusted comment: signature from minisign secret key\n${Buffer.concat([Buffer.from(algorithm), key.id, sig]).toString('base64')}\ntrusted comment: ${comment}\n${global.toString('base64')}\n`;
}

const ED = edKey();
const SLH = slhKey();
const SIGNATURE_011 = classicSign(ED, Buffer.from(SUMS_011), trustedComment('0.1.1'));

/** A machine for main(): records each program run, answers as gh and minisign 2 would, reads `files`. */
function machine({ files = {}, missing = [], fail = {}, tracked = () => true, comment = trustedComment('0.1.1'), version = 'minisign 2.0.1\n' } = {}) {
    const calls = [];
    const errors = [];
    const logs = [];
    const fs = {
        [join(ROOT, CLASSIC.publicKey)]: ED.text,
        [join(ROOT, SLH_DSA.publicKey)]: SLH,
        [join(DIR, 'SHA256SUMS')]: SUMS_011,
        [join(DIR, CLASSIC.signature)]: SIGNATURE_011,
        ...files,
    };
    for (const p of missing) delete fs[p];
    const run = (program, args, opts = {}) => {
        const sig = args.includes('-x') ? args[args.indexOf('-x') + 1].split('/').pop() : '';
        const what = `${program} ${args[0]}${args[0] === 'release' ? ` ${args[1]}` : ''}${sig ? ` ${sig}` : ''}`;
        calls.push({ program, args, interactive: !!opts.interactive, what });
        if (fail[what]) return { status: 1, stdout: '', stderr: 'failed' };
        if (what === 'minisign -v') return { status: 0, stdout: version, stderr: '' };
        if (what.startsWith('minisign -V')) return { status: 0, stdout: `Signature and comment signature verified\nTrusted comment: ${comment}\n`, stderr: '' };
        return { status: 0, stdout: '', stderr: '' };
    };
    const read = (p) => {
        if (!Object.hasOwn(fs, p)) throw new Error(`no file ${p}`);
        return fs[p];
    };
    const io = {
        run,
        exists: (p) => Object.hasOwn(fs, p),
        read,
        readBytes: (p) => Buffer.from(read(p)),
        tracked,
        tempDir: () => DIR,
        log: (s) => logs.push(s),
        error: (s) => errors.push(s),
    };
    return { io, calls, errors, logs };
}
const SIGNING = ['minisign -S SHA256SUMS.minisig', 'minisign -S SHA256SUMS.minisig2'];
const attached = (calls) => calls.some((c) => c.what === 'gh release upload');

/** The installed minisign's major version, or null. */
const installed = (() => {
    const r = spawnSync('minisign', ['-v'], { encoding: 'utf8' });
    return r.status === 0 ? minisignMajor(`${r.stdout}${r.stderr}`) : null;
})();

// ---- PASSING

test('PASSING: the SHA256SUMS of 0.1.1, as attached to its release, is read without a fault', () => {
    assert.deepEqual(sumsFaults(SUMS_011, '0.1.1'), []);
});

test('PASSING: the two keys the repository publishes are read as their kinds, Ed25519 9B21A5EE7AD201FF and SLH-DSA 3122616FB16070E1', () => {
    const classic = readFileSync(join(ROOT, CLASSIC.publicKey), 'utf8');
    const slh = readFileSync(join(ROOT, SLH_DSA.publicKey), 'utf8');
    assert.deepEqual(publicKeyFaults(classic, CLASSIC), []);
    assert.deepEqual(publicKeyFaults(slh, SLH_DSA), []);
    assert.equal(publicKeyId(classic), PUBLISHED.classic[0]);
    assert.equal(publicKeyId(slh), PUBLISHED.slh[0]);
    assert.equal(classic, `untrusted comment: minisign public key ${PUBLISHED.classic[0]}\n${PUBLISHED.classic[1]}\n`);
    assert.equal(slh, `untrusted comment: minisign2 public key ${PUBLISHED.slh[0]}\n${PUBLISHED.slh[1]}\n`);
});

test('PASSING: with both keys committed, the script downloads the sums, signs them with the Ed25519 key in the classic format then with the SLH-DSA key, checks each against its key, then attaches both at once', () => {
    const { io, calls, errors } = machine();
    assert.equal(main(['v0.1.1', '--secret-key', '/Volumes/OFFLINE/ed25519.key', '--secret-key2', '/Volumes/OFFLINE/slh-dsa.key'], io), 0, errors.join('\n'));
    assert.deepEqual(calls.map((c) => c.what), ['minisign -v', 'gh release download', ...SIGNING, 'minisign -V SHA256SUMS.minisig', 'minisign -V SHA256SUMS.minisig2', 'gh release upload']);
    assert.deepEqual(calls[1].args, ['release', 'download', 'v0.1.1', '--repo', REPO, '--pattern', 'SHA256SUMS', '--dir', DIR]);
    const comment = ['-t', 'btc-migration-kit 0.1.1 SHA256SUMS, signed by the maintainer'];
    assert.deepEqual(calls[2].args, ['-S', '-l', '-s', '/Volumes/OFFLINE/ed25519.key', '-m', join(DIR, 'SHA256SUMS'), '-x', join(DIR, 'SHA256SUMS.minisig'), ...comment]);
    assert.deepEqual(calls[3].args, ['-S', '-s', '/Volumes/OFFLINE/slh-dsa.key', '-m', join(DIR, 'SHA256SUMS'), '-x', join(DIR, 'SHA256SUMS.minisig2'), ...comment]);
    assert.deepEqual(calls[6].args, ['release', 'upload', 'v0.1.1', join(DIR, 'SHA256SUMS.minisig'), join(DIR, 'SHA256SUMS.minisig2'), '--repo', REPO, '--clobber']);
});

test('PASSING: the classic signature the maintainer attached to 0.1.2, the first release signed, is read as minisign 0.11 reads it, by keys/minisign.pub, with the comment the script writes', () => {
    const key = readFileSync(join(ROOT, CLASSIC.publicKey), 'utf8');
    assert.deepEqual(sumsFaults(SUMS_012, '0.1.2'), []);
    assert.deepEqual(classicSignatureFaults(SIGNATURE_012, key, Buffer.from(SUMS_012), trustedComment('0.1.2')), []);
    assert.equal(SIGNATURE_012.length, 322);
    // One byte of the sums changed, and it no longer verifies.
    assert.match(classicSignatureFaults(SIGNATURE_012, key, Buffer.from(SUMS_012.replace('3af9', '3af8')), trustedComment('0.1.2')).join(), /does not verify/);
});

test('PASSING: a classic signature made as minisign 0.11 makes it, of the file (Ed) or of its BLAKE2b-512 (ED), is accepted', () => {
    const data = Buffer.from(SUMS_011);
    for (const algorithm of ['Ed', 'ED']) {
        assert.deepEqual(classicSignatureFaults(classicSign(ED, data, trustedComment('0.1.1'), algorithm), ED.text, data, trustedComment('0.1.1')), [], algorithm);
    }
});

test('PASSING: with the real minisign 2, keys made for the test and thrown away, the script\'s own commands give a classic signature minisign 0.11 reads and an SLH-DSA one minisign 2 verifies', { skip: !(installed >= MINISIGN_MAJOR) && 'minisign 2.0 or later is not installed' }, () => {
    const work = mkdtempSync(join(tmpdir(), 'bmk-sign-sums-real-'));
    try {
        mkdirSync(join(work, 'keys'));
        mkdirSync(join(work, 'dir'));
        for (const [flags, name] of [[['-E'], 'minisign'], [[], 'minisign2']]) {
            const made = spawnSync('minisign', ['-G', ...flags, '-W', '-p', join(work, 'keys', `${name}.pub`), '-s', join(work, `${name}.key`)], { encoding: 'utf8' });
            assert.equal(made.status, 0, made.stderr);
        }
        const uploads = [];
        const run = (program, args) => {
            if (program === 'gh' && args[1] === 'download') {
                writeFileSync(join(work, 'dir', 'SHA256SUMS'), SUMS_011);
                return { status: 0, stdout: '', stderr: '' };
            }
            if (program === 'gh') {
                uploads.push(args);
                return { status: 0, stdout: '', stderr: '' };
            }
            const r = spawnSync(program, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
            return { status: r.status, stdout: r.stdout, stderr: r.stderr };
        };
        const errors = [];
        const status = main(['v0.1.1', '--secret-key', join(work, 'minisign.key'), '--secret-key2', join(work, 'minisign2.key'), '--no-upload'], {
            root: work, run, tracked: () => true, tempDir: () => join(work, 'dir'), log: () => {}, error: (s) => errors.push(s),
        });
        assert.equal(status, 0, errors.join('\n'));
        assert.deepEqual(uploads, [], 'nothing sent');
        const classic = readFileSync(join(work, 'dir', 'SHA256SUMS.minisig'), 'utf8');
        assert.equal(Buffer.from(classic.split('\n')[1], 'base64').subarray(0, 2).toString('latin1'), 'Ed', 'the legacy format, which every minisign reads');
        assert.deepEqual(classicSignatureFaults(classic, readFileSync(join(work, 'keys', 'minisign.pub'), 'utf8'), Buffer.from(SUMS_011), trustedComment('0.1.1')), []);
        const slh = spawnSync('minisign', ['-Vm', join(work, 'dir', 'SHA256SUMS'), '-x', join(work, 'dir', 'SHA256SUMS.minisig2'), '-p', join(work, 'keys', 'minisign2.pub')], { encoding: 'utf8' });
        assert.equal(slh.status, 0, slh.stderr);
        assert.match(slh.stdout, /Trusted comment: btc-migration-kit 0\.1\.1 SHA256SUMS, signed by the maintainer/);
        // The check a person makes, with the default name of each signature for its key.
        const plain = spawnSync('minisign', ['-Vm', join(work, 'dir', 'SHA256SUMS'), '-p', join(work, 'keys', 'minisign.pub')], { encoding: 'utf8' });
        assert.equal(plain.status, 0, plain.stderr);
    } finally {
        rmSync(work, { recursive: true, force: true });
    }
});

// ---- BREAKING

test('BREAKING: a key missing, not committed, not a minisign key or of the other kind, no minisign, a minisign before 2.0, a failed download: each refused, nothing signed, nothing attached', () => {
    const classicAt = join(ROOT, CLASSIC.publicKey);
    const slhAt = join(ROOT, SLH_DSA.publicKey);
    const [, line] = ED.text.split('\n');
    const cases = [
        [{ missing: [slhAt] }, /keys\/minisign2\.pub is not in the repository/],
        [{ missing: [classicAt] }, /keys\/minisign\.pub is not in the repository/],
        [{ tracked: (f) => f !== SLH_DSA.publicKey }, /keys\/minisign2\.pub is not committed: a key the repository does not publish signs nothing/],
        [{ files: { [classicAt]: 'ssh-ed25519 AAAA... maintainer\n' } }, /keys\/minisign\.pub is not a minisign Ed25519 public key/],
        // An RW key (Ed25519) given as minisign2.pub, under either comment, and the SLH-DSA key given as minisign.pub.
        [{ files: { [slhAt]: ED.text } }, /keys\/minisign2\.pub is not a minisign SLH-DSA public key/],
        [{ files: { [slhAt]: ED.text.replace('minisign public key', 'minisign2 public key') } }, /keys\/minisign2\.pub is not a minisign SLH-DSA public key/],
        [{ files: { [classicAt]: SLH } }, /keys\/minisign\.pub is not a minisign Ed25519 public key/],
        [{ files: { [classicAt]: `untrusted comment: minisign public key 0123456789ABCDEF\n${line}\n` } }, /names the key 0123456789ABCDEF in its comment, but holds the key/],
        [{ files: { [classicAt]: `untrusted comment: minisign public key ${keyId(ED.id)}\n${line.slice(0, -1)}\n` } }, /is not a minisign Ed25519 public key/],
        [{ fail: { 'minisign -v': true } }, /minisign is not installed/],
        [{ version: 'minisign 0.11\n' }, /minisign 2\.0 or later is needed to sign with SLH-DSA; this one says "minisign 0\.11"/],
        [{ fail: { 'gh release download': true } }, /could not be downloaded/],
    ];
    for (const [setup, message] of cases) {
        const { io, calls, errors } = machine(setup);
        assert.equal(main(['v0.1.1'], io), 1, String(message));
        assert.match(errors.join('\n'), message);
        assert.ok(!calls.some((c) => c.what.startsWith('minisign -S') || c.what === 'gh release upload'), `${message}: nothing signed or attached`);
    }
});

test('BREAKING: sums of another release, with a file missing, one added, one twice, a line altered or no final new line are refused before minisign signs', () => {
    const lines = SUMS_011.trimEnd().split('\n');
    const cases = [
        ['v0.1.2', SUMS_011, /names btc-migration-kit_0\.1\.1_macos_universal\.dmg, which is not a file of the release 0\.1\.2/],
        ['v0.1.1', `${lines.slice(1).join('\n')}\n`, /does not name btc-migration-kit_0\.1\.1_macos_universal\.dmg/],
        ['v0.1.1', `${SUMS_011}${'0'.repeat(64)}  btc-migration-kit_0.1.1_linux_x86_64.rpm\n`, /names btc-migration-kit_0\.1\.1_linux_x86_64\.rpm, which is not a file/],
        ['v0.1.1', `${SUMS_011}${lines[0]}\n`, /names btc-migration-kit_0\.1\.1_macos_universal\.dmg twice/],
        ['v0.1.1', SUMS_011.replace('d755161a', 'D755161A'), /line 1, is not "<sha256>  <name>"/],
        ['v0.1.1', SUMS_011.replace('  btc-migration-kit_0.1.1_linux_amd64.deb', ' btc-migration-kit_0.1.1_linux_amd64.deb'), /line 4, is not/],
        ['v0.1.1', SUMS_011.trimEnd(), /does not end with a new line/],
    ];
    for (const [tag, sums, message] of cases) {
        const { io, calls, errors } = machine({ files: { [join(DIR, 'SHA256SUMS')]: sums }, comment: trustedComment(tag.slice(1)) });
        assert.equal(main([tag], io), 1, String(message));
        assert.match(errors.join('\n'), message);
        assert.ok(!calls.some((c) => c.what.startsWith('minisign -S')), `${message}: not signed`);
    }
});

test('BREAKING: an SLH-DSA signature without the classic one is never attached: the classic signing or check failing, or the classic file in minisign 2\'s own format, of another key, of other sums or with another comment', () => {
    const other = edKey();
    const data = Buffer.from(SUMS_011);
    const sigAt = join(DIR, CLASSIC.signature);
    // What minisign 2 writes with an SLH-DSA key, and a classic file whose signature is not Ed or ED.
    const slhSignature = `untrusted comment: signature from minisign2 secret key\n${Buffer.concat([Buffer.from('SL'), ED.id, randomBytes(7856)]).toString('base64')}\ntrusted comment: ${trustedComment('0.1.1')}\n`;
    const lines = SIGNATURE_011.split('\n');
    const notEd = [lines[0], Buffer.concat([Buffer.from('SL'), ED.id, randomBytes(64)]).toString('base64'), ...lines.slice(2)].join('\n');
    const cases = [
        [{ fail: { 'minisign -S SHA256SUMS.minisig': true } }, /minisign did not sign with the Ed25519 key \(the key, or its password\): nothing is attached/],
        [{ fail: { 'minisign -V SHA256SUMS.minisig': true } }, /SHA256SUMS\.minisig does not verify against keys\/minisign\.pub: was it made with another key\? Nothing is attached/],
        [{ files: { [sigAt]: slhSignature } }, /SHA256SUMS\.minisig is not a signature in minisign's classic format/],
        [{ files: { [sigAt]: notEd } }, /SHA256SUMS\.minisig is not in minisign's classic format \(Ed or ED, then the key id and 64 bytes\): minisign 0\.11 cannot read it/],
        [{ files: { [sigAt]: classicSign(other, data, trustedComment('0.1.1')) } }, /SHA256SUMS\.minisig is signed by the key [0-9A-F]{16}, not by keys\/minisign\.pub/],
        [{ files: { [sigAt]: classicSign(ED, Buffer.from(SUMS_011.replace('d755', 'e755')), trustedComment('0.1.1')) } }, /SHA256SUMS\.minisig does not verify against keys\/minisign\.pub for these sums/],
        [{ files: { [sigAt]: classicSign(ED, data, trustedComment('0.1.0')) } }, /the trusted comment of SHA256SUMS\.minisig is "btc-migration-kit 0\.1\.0 SHA256SUMS, signed by the maintainer", not "btc-migration-kit 0\.1\.1 SHA256SUMS, signed by the maintainer"/],
        [{ files: { [sigAt]: SIGNATURE_011.replace('trusted comment: btc-migration-kit 0.1.1', 'trusted comment: btc-migration-kit 9.9.9') } }, /the trusted comment of SHA256SUMS\.minisig is not the one its key signed/],
    ];
    for (const [setup, message] of cases) {
        const { io, calls, errors } = machine(setup);
        assert.equal(main(['v0.1.1'], io), 1, String(message));
        assert.match(errors.join('\n'), message);
        assert.ok(!attached(calls), `${message}: nothing attached`);
    }
    // The classic signing failed: the SLH-DSA one is not even made.
    const { io, calls } = machine({ fail: { 'minisign -S SHA256SUMS.minisig': true } });
    main(['v0.1.1'], io);
    assert.ok(!calls.some((c) => c.what === 'minisign -S SHA256SUMS.minisig2'));
});

test('BREAKING: the SLH-DSA signature failing to sign, to verify or naming another tag leaves the classic one unattached too', () => {
    for (const [setup, message] of [
        [{ fail: { 'minisign -S SHA256SUMS.minisig2': true } }, /minisign did not sign with the SLH-DSA key/],
        [{ fail: { 'minisign -V SHA256SUMS.minisig2': true } }, /SHA256SUMS\.minisig2 does not verify against keys\/minisign2\.pub/],
        [{ comment: trustedComment('0.1.0') }, /the trusted comment of SHA256SUMS\.minisig is not "btc-migration-kit 0\.1\.1 SHA256SUMS, signed by the maintainer"/],
        [{ fail: { 'gh release upload': true } }, /SHA256SUMS\.minisig and SHA256SUMS\.minisig2 could not be attached/],
    ]) {
        const { io, calls, errors } = machine(setup);
        assert.equal(main(['v0.1.1'], io), 1, String(message));
        assert.match(errors.join('\n'), message);
        if (!/could not be attached/.test(String(message))) assert.ok(!attached(calls), `${message}: nothing attached`);
    }
});

test('BREAKING: a command line without a version tag, or with what the script does not know, is refused with its usage, by the module and by the program run for real', () => {
    for (const argv of [[], ['latest'], ['0.1.1'], ['v0.1'], ['v0.1.1', '--force'], ['v0.1.1', 'v0.1.2'], ['v0.1.1', '--secret-key'], ['v0.1.1', '--secret-key2'], ['v0.1.1', '--secret-key', 'a', '--secret-key', 'b'], ['v0.1.1', '--password', 'x']]) {
        assert.throws(() => parseArgs(argv), /usage: node scripts\/sign-sums\.mjs vX\.Y\.Z/, argv.join(' '));
        const { io, calls } = machine();
        assert.equal(main(argv, io), 1);
        assert.deepEqual(calls, [], `${argv.join(' ')}: nothing run`);
    }
    const real = spawnSync(process.execPath, [join(ROOT, 'scripts', 'sign-sums.mjs'), 'latest'], { encoding: 'utf8' });
    assert.equal(real.status, 1);
    assert.ok(real.stderr.includes(`sign-sums: ${USAGE} (the tag is a version: v0.1.2, not latest)`), real.stderr);
    assert.equal(real.stdout, '');
});

// ---- NEUTRAL

test('NEUTRAL: --no-upload signs and checks and attaches nothing; each secret key goes to its own signing alone, and without one minisign keeps its default; the sums are only read', () => {
    const { io, calls, errors, logs } = machine();
    assert.equal(main(['v0.1.1', '--no-upload', '--secret-key', '/Volumes/OFFLINE/ed25519.key', '--secret-key2', '/Volumes/OFFLINE/slh-dsa.key'], io), 0, errors.join('\n'));
    assert.deepEqual(calls.map((c) => c.what), ['minisign -v', 'gh release download', ...SIGNING, 'minisign -V SHA256SUMS.minisig', 'minisign -V SHA256SUMS.minisig2']);
    assert.deepEqual(calls.filter((c) => c.args.includes('/Volumes/OFFLINE/ed25519.key')).map((c) => c.what), ['minisign -S SHA256SUMS.minisig']);
    assert.deepEqual(calls.filter((c) => c.args.includes('/Volumes/OFFLINE/slh-dsa.key')).map((c) => c.what), ['minisign -S SHA256SUMS.minisig2']);
    assert.match(logs.at(-1), /^--no-upload: .*SHA256SUMS\.minisig and .*SHA256SUMS\.minisig2 are left for you, not attached$/);
    // The sums are passed to minisign by their path, never written by the script.
    assert.ok(calls.every((c) => !c.args.some((a) => a.includes(SUMS_011.slice(0, 64)))));
    const plain = commands({ tag: 'v0.1.1', version: '0.1.1', dir: DIR, publicKeys: { [CLASSIC.publicKey]: 'k1', [SLH_DSA.publicKey]: 'k2' }, upload: true });
    for (const [, args] of plain.filter(([p, a]) => p === 'minisign' && a[0] === '-S')) assert.ok(!args.includes('-s'), 'minisign signs with its own default key');
    assert.deepEqual(parseArgs(['v1.20.300']), { tag: 'v1.20.300', version: '1.20.300', secretKeys: {}, upload: true });
});

test('NEUTRAL: the passwords stay between minisign and the terminal: only the two signings talk to it, and nothing the script runs or prints carries a password', () => {
    const { io, calls, logs } = machine();
    main(['v0.1.1'], io);
    assert.deepEqual(calls.filter((c) => c.interactive).map((c) => c.what), SIGNING);
    for (const c of calls) assert.ok(!c.args.some((a) => /pass/i.test(a)), c.what);
    assert.ok(logs.some((l) => /signs with the Ed25519 key .* it asks for that key's password/.test(l)));
    assert.ok(logs.some((l) => /signs with the SLH-DSA key .* it asks for that key's password/.test(l)));
    assert.ok(!/readline|process\.stdin|getpass|password\s*=/i.test(readFileSync(join(ROOT, 'scripts', 'sign-sums.mjs'), 'utf8')), 'the script reads nothing from the terminal');
});

// ---- INVERSE

test('INVERSE: what each key signs is checked back with the published key of the same kind, on the same sums and the same signature file; the workflow takes both off when it writes the sums again', () => {
    const publicKeys = { [CLASSIC.publicKey]: join(ROOT, CLASSIC.publicKey), [SLH_DSA.publicKey]: join(ROOT, SLH_DSA.publicKey) };
    const all = commands({ tag: 'v0.1.1', version: '0.1.1', dir: DIR, publicKeys, upload: true });
    const after = (args, flag) => args[args.indexOf(flag) + 1];
    for (const [k, key] of KEYS.entries()) {
        const [, sign] = all[1 + k];
        const [, check] = all[1 + KEYS.length + k];
        assert.equal(after(check, '-m'), after(sign, '-m'));
        assert.equal(after(check, '-x'), after(sign, '-x'));
        assert.equal(after(check, '-x'), join(DIR, key.signature));
        assert.equal(after(check, '-p'), join(ROOT, key.publicKey));
    }
    const workflow = readWorkflow();
    for (const sig of ['SHA256SUMS.minisig', 'SHA256SUMS.minisig2']) {
        const name = sig.replace('.', '\\.');
        assert.match(workflow, new RegExp(`if \\[ -e ${name} \\]; then gh release delete-asset "\\$TAG" ${name} --repo "\\$GITHUB_REPOSITORY" --yes; fi`), sig);
    }
    assert.match(workflow, /rm -f SHA256SUMS SHA256SUMS\.minisig SHA256SUMS\.minisig2\n/);
});

test('INVERSE: a classic signature verifies with the key that made it and with no other; made then checked, the sums and the comment come back as they were', () => {
    const data = Buffer.from(SUMS_011);
    const signed = classicSign(ED, data, trustedComment('0.1.2'));
    assert.deepEqual(classicSignatureFaults(signed, ED.text, data, trustedComment('0.1.2')), []);
    assert.match(classicSignatureFaults(signed, edKey().text, data, trustedComment('0.1.2')).join(), /is signed by the key/);
    assert.equal(signed.split('\n')[2], 'trusted comment: btc-migration-kit 0.1.2 SHA256SUMS, signed by the maintainer');
    assert.equal(keyId(Buffer.from(signed.split('\n')[1], 'base64').subarray(2, 10)), publicKeyId(ED.text));
});

// ---- DERIVED

test('DERIVED: the names the script accepts are those the release workflow sums and the site offers, at every version; the signatures are named as the workflow takes them off', () => {
    const summed = summedFiles(simulate(parseYaml(readWorkflow()), {})).filter((f) => f !== 'SHA256SUMS');
    const accepted = (version) => {
        const lines = offeredFiles(version).filter((f) => f !== 'SHA256SUMS').map((f) => `${'a'.repeat(64)}  ${f}`);
        assert.deepEqual(sumsFaults(`${lines.join('\n')}\n`, version), [], version);
        return offeredFiles(version).filter((f) => f !== 'SHA256SUMS');
    };
    assert.deepEqual(accepted(VERSION).sort(), summed);
    assert.deepEqual([...summed, 'SHA256SUMS'].sort(), CONVENTION_FILES);
    accepted('0.1.1');
    accepted('10.20.30');
    assert.equal(`https://github.com/${REPO}`, SITE_REPO);
    assert.equal(trustedComment('0.1.1'), 'btc-migration-kit 0.1.1 SHA256SUMS, signed by the maintainer');
    assert.deepEqual(KEYS.map((k) => [k.publicKey, k.signature, k.name]), [['keys/minisign.pub', 'SHA256SUMS.minisig', 'Ed25519'], ['keys/minisign2.pub', 'SHA256SUMS.minisig2', 'SLH-DSA']]);
});

test('DERIVED: keys/ says that both keys exist, with their roles and identifiers; the documents write each key out in full and the command that checks each signature', () => {
    const read = (f) => readFileSync(join(ROOT, f), 'utf8');
    const readme = read('keys/README.md');
    for (const [key, [id, line]] of [[CLASSIC, PUBLISHED.classic], [SLH_DSA, PUBLISHED.slh]]) {
        assert.equal(spawnSync('git', ['-C', ROOT, 'ls-files', '--error-unmatch', key.publicKey]).status, 0, `${key.publicKey} is committed`);
        assert.equal(publicKeyId(read(key.publicKey)), id);
        assert.ok(readme.includes(`\`${key.publicKey}\``) && readme.includes(id) && readme.includes(key.name), `keys/README.md names ${key.publicKey}, ${key.name}, ${id}`);
        for (const doc of ['docs/RELEASING.md', 'CODE-SIGNING-POLICY.md']) assert.ok(read(doc).includes(line), `${doc} writes the ${key.name} key out`);
        assert.ok(read('docs/RELEASING.md').includes(id), `RELEASING.md names ${id}`);
    }
    assert.ok(!/does not exist yet|not made yet|once (the key|it) exists/i.test(readme + read('docs/RELEASING.md') + read('README.md') + read('CODE-SIGNING-POLICY.md')), 'no document says the key is missing');
    assert.match(readme, /SLH-DSA \(hash-based signatures\)/);
    for (const doc of ['README.md', 'docs/RELEASING.md']) {
        assert.ok(read(doc).includes('minisign -Vm SHA256SUMS -p minisign.pub'), doc);
        assert.ok(read(doc).includes('minisign -Vm SHA256SUMS -x SHA256SUMS.minisig2 -p minisign2.pub'), doc);
    }
    for (const doc of ['CODE-SIGNING-POLICY.md', 'docs/RELEASING.md']) assert.ok(read(doc).includes('SHA256SUMS.minisig2'), doc);
});
