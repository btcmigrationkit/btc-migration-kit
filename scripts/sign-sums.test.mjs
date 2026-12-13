// Proofs of scripts/sign-sums.mjs, the maintainer's signature of a release's SHA256SUMS
// (node --test scripts/sign-sums.test.mjs, step `repo` of scripts/ci.sh). Five classes. The machine
// is replaced by a recorder: no key is made, no minisign or gh is run, nothing is sent.
//
//   PASSING   the sums of 0.1.1 as published are read without a fault; with a committed key, the
//             script downloads, signs, checks and attaches, in that order;
//   BREAKING  no key in the repository (the case today, run for real), a key not committed or not a
//             minisign key, no minisign, a failed download, sums of another release or altered, a
//             signature that does not verify or names another tag, a bad command line: each refused,
//             and nothing attached;
//   NEUTRAL   --no-upload signs and checks and attaches nothing; the sums are only read; the secret
//             key's path goes to minisign's signing alone; without --secret-key minisign's own default;
//   INVERSE   what is signed is checked back with the published key on the same files; the
//             workflow takes the signature off when it writes the sums again;
//   DERIVED   the names the script accepts are the ones the workflow sums and the site offers; the
//             signature's name is the one the workflow takes off; keys/ says whether the key exists.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { PUBLIC_KEY, REPO, ROOT, SIGNATURE, commands, main, parseArgs, publicKeyFaults, sumsFaults, trustedComment } from './sign-sums.mjs';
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
/** A public key of minisign's form, made up for the test: no secret key goes with it. */
const KEY = `untrusted comment: minisign public key 0123456789ABCDEF\nRW${'A'.repeat(54)}\n`;
const DIR = '/tmp/sign-sums-test';

/** A machine for main(): records each program run, answers as gh and minisign would, reads `files`. */
function machine({ files = {}, fail = {}, tracked = true, comment = trustedComment('v0.1.1') } = {}) {
    const calls = [];
    const errors = [];
    const fs = { [join(ROOT, PUBLIC_KEY)]: KEY, [join(DIR, 'SHA256SUMS')]: SUMS_011, ...files };
    const run = (program, args, opts = {}) => {
        const what = `${program} ${args[0]}${args[0] === 'release' ? ` ${args[1]}` : ''}`;
        calls.push({ program, args, interactive: !!opts.interactive, what });
        if (fail[what]) return { status: 1, stdout: '', stderr: 'failed' };
        if (what === 'minisign -V') return { status: 0, stdout: `Signature and comment signature verified\nTrusted comment: ${comment}\n`, stderr: '' };
        return { status: 0, stdout: '', stderr: '' };
    };
    const io = {
        run,
        exists: (p) => Object.hasOwn(fs, p),
        read: (p) => {
            if (!Object.hasOwn(fs, p)) throw new Error(`no file ${p}`);
            return fs[p];
        },
        tracked: () => tracked,
        tempDir: () => DIR,
        log: () => {},
        error: (s) => errors.push(s),
    };
    return { io, calls, errors };
}

// ---- PASSING

test('PASSING: the SHA256SUMS of 0.1.1, as attached to its release, is read without a fault', () => {
    assert.deepEqual(sumsFaults(SUMS_011, '0.1.1'), []);
});

test('PASSING: with a committed key, the script downloads the sums, signs them, checks the signature against the key, then attaches it, in that order', () => {
    const { io, calls, errors } = machine();
    assert.equal(main(['v0.1.1', '--secret-key', '/Volumes/OFFLINE/key'], io), 0, errors.join('\n'));
    assert.deepEqual(calls.map((c) => c.what), ['minisign -v', 'gh release download', 'minisign -S', 'minisign -V', 'gh release upload']);
    assert.deepEqual(calls[1].args, ['release', 'download', 'v0.1.1', '--repo', REPO, '--pattern', 'SHA256SUMS', '--dir', DIR]);
    assert.deepEqual(calls[2].args, ['-S', '-s', '/Volumes/OFFLINE/key', '-m', join(DIR, 'SHA256SUMS'), '-x', join(DIR, SIGNATURE), '-t', 'btc-migration-kit v0.1.1 SHA256SUMS']);
    assert.equal(calls[2].interactive, true, 'minisign asks for the password itself');
    assert.deepEqual(calls[4].args, ['release', 'upload', 'v0.1.1', join(DIR, SIGNATURE), '--repo', REPO, '--clobber']);
});

// ---- BREAKING

test('BREAKING: today the repository has no key: the script, run for real, refuses before it downloads or signs anything', () => {
    if (existsSync(join(ROOT, PUBLIC_KEY))) return; // once the key is committed, the DERIVED proof below holds it instead
    const run = spawnSync(process.execPath, [join(ROOT, 'scripts', 'sign-sums.mjs'), 'v0.1.1'], { encoding: 'utf8', env: { PATH: '/nonexistent' } });
    assert.equal(run.status, 1);
    assert.match(run.stderr, /keys\/minisign\.pub is not in the repository: .* nothing is signed until then/);
    assert.equal(run.stdout, '');
});

test('BREAKING: a key not committed, a file that is not a minisign key, no minisign, a failed download: each refused, nothing signed, nothing attached', () => {
    const cases = [
        [{ tracked: false }, /is not committed: a key the repository does not publish signs nothing/],
        [{ files: { [join(ROOT, PUBLIC_KEY)]: 'ssh-ed25519 AAAA... maintainer\n' } }, /is not a minisign public key/],
        [{ files: { [join(ROOT, PUBLIC_KEY)]: `untrusted comment: x\nRW${'A'.repeat(53)}\n` } }, /is not a minisign public key/],
        [{ fail: { 'minisign -v': true } }, /minisign is not installed/],
        [{ fail: { 'gh release download': true } }, /could not be downloaded/],
    ];
    for (const [setup, message] of cases) {
        const { io, calls, errors } = machine(setup);
        assert.equal(main(['v0.1.1'], io), 1, String(message));
        assert.match(errors.join('\n'), message);
        assert.ok(!calls.some((c) => c.what === 'minisign -S' || c.what === 'gh release upload'), `${message}: nothing signed or attached`);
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
        const { io, calls, errors } = machine({ files: { [join(DIR, 'SHA256SUMS')]: sums }, comment: trustedComment(tag) });
        assert.equal(main([tag], io), 1, String(message));
        assert.match(errors.join('\n'), message);
        assert.ok(!calls.some((c) => c.what === 'minisign -S'), `${message}: not signed`);
    }
});

test('BREAKING: a signature that does not verify against the published key, or whose trusted comment names another tag, is not attached', () => {
    for (const [setup, message] of [
        [{ fail: { 'minisign -V': true } }, /does not verify against keys\/minisign\.pub/],
        [{ comment: trustedComment('v0.1.0') }, /trusted comment is not "btc-migration-kit v0\.1\.1 SHA256SUMS"/],
        [{ fail: { 'minisign -S': true } }, /minisign did not sign/],
        [{ fail: { 'gh release upload': true } }, /could not be attached/],
    ]) {
        const { io, calls, errors } = machine(setup);
        assert.equal(main(['v0.1.1'], io), 1, String(message));
        assert.match(errors.join('\n'), message);
        if (!/could not be attached/.test(String(message))) assert.ok(!calls.some((c) => c.what === 'gh release upload'), `${message}: nothing attached`);
    }
});

test('BREAKING: a command line without a version tag, or with what the script does not know, is refused with its usage', () => {
    for (const argv of [[], ['latest'], ['0.1.1'], ['v0.1'], ['v0.1.1', '--force'], ['v0.1.1', 'v0.1.2'], ['v0.1.1', '--secret-key']]) {
        assert.throws(() => parseArgs(argv), /usage: node scripts\/sign-sums\.mjs vX\.Y\.Z/, argv.join(' '));
        const { io, calls } = machine();
        assert.equal(main(argv, io), 1);
        assert.deepEqual(calls, [], `${argv.join(' ')}: nothing run`);
    }
});

// ---- NEUTRAL

test('NEUTRAL: --no-upload signs and checks and attaches nothing; the sums are only read; the secret key goes to the signing alone, and without it minisign keeps its default', () => {
    const { io, calls, errors } = machine();
    assert.equal(main(['v0.1.1', '--no-upload', '--secret-key', '/Volumes/OFFLINE/key'], io), 0, errors.join('\n'));
    assert.deepEqual(calls.map((c) => c.what), ['minisign -v', 'gh release download', 'minisign -S', 'minisign -V']);
    assert.deepEqual(calls.filter((c) => c.args.includes('/Volumes/OFFLINE/key')).map((c) => c.what), ['minisign -S']);
    // The sums are passed to minisign by their path, never written by the script.
    assert.ok(calls.every((c) => !c.args.some((a) => a.includes(SUMS_011.slice(0, 64)))));
    const plain = commands({ tag: 'v0.1.1', dir: DIR, secretKey: null, publicKey: 'k', upload: true });
    assert.ok(!plain[1][1].includes('-s'), 'minisign signs with its own default key');
    assert.deepEqual(plain.map(([p, a]) => `${p} ${a[0]}${a[0] === 'release' ? ` ${a[1]}` : ''}`), ['gh release download', 'minisign -S', 'minisign -V', 'gh release upload']);
    assert.deepEqual(parseArgs(['v1.20.300']), { tag: 'v1.20.300', version: '1.20.300', secretKey: null, upload: true });
});

// ---- INVERSE

test('INVERSE: the signature made is checked back with the published key on the same sums and the same signature file; the workflow takes it off when it writes the sums again', () => {
    const [, sign, check] = commands({ tag: 'v0.1.1', dir: DIR, secretKey: null, publicKey: join(ROOT, PUBLIC_KEY), upload: true });
    const after = (args, flag) => args[args.indexOf(flag) + 1];
    assert.equal(after(check[1], '-m'), after(sign[1], '-m'));
    assert.equal(after(check[1], '-x'), after(sign[1], '-x'));
    assert.equal(after(check[1], '-p'), join(ROOT, 'keys', 'minisign.pub'));
    const workflow = readWorkflow();
    assert.match(workflow, new RegExp(`if \\[ -e ${SIGNATURE.replace('.', '\\.')} \\]; then gh release delete-asset "\\$TAG" ${SIGNATURE.replace('.', '\\.')}`));
    assert.match(workflow, /rm -f SHA256SUMS SHA256SUMS\.minisig\n/);
});

// ---- DERIVED

test('DERIVED: the names the script accepts are those the release workflow sums and the site offers, at every version', () => {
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
    assert.equal(trustedComment('v0.1.1'), 'btc-migration-kit v0.1.1 SHA256SUMS');
    assert.equal(SIGNATURE, 'SHA256SUMS.minisig');
});

test('DERIVED: keys/ says whether the key exists, and a key once there is a minisign key the repository tracks', () => {
    const readme = readFileSync(join(ROOT, 'keys', 'README.md'), 'utf8');
    assert.ok(readme.includes('`keys/minisign.pub`'));
    if (existsSync(join(ROOT, PUBLIC_KEY))) {
        assert.deepEqual(publicKeyFaults(readFileSync(join(ROOT, PUBLIC_KEY), 'utf8')), []);
        assert.equal(spawnSync('git', ['-C', ROOT, 'ls-files', '--error-unmatch', PUBLIC_KEY]).status, 0, 'committed');
        assert.ok(!/does not exist yet/.test(readme), 'keys/README.md no longer says it is missing');
        const key = readFileSync(join(ROOT, PUBLIC_KEY), 'utf8').split('\n')[1];
        assert.ok(readFileSync(join(ROOT, 'docs', 'RELEASING.md'), 'utf8').includes(key), 'RELEASING.md writes the key out');
    } else {
        assert.match(readme, /\*\*The key does not exist yet\.\*\*/);
        assert.match(readFileSync(join(ROOT, 'docs', 'RELEASING.md'), 'utf8'), /The key does not exist yet: no release has `SHA256SUMS\.minisig` so far\./);
    }
    assert.deepEqual(publicKeyFaults(KEY), []);
});
