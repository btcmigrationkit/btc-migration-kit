// Correction of the third audit, finding "no job that compiles holds a token that can write, nor a job
// where a signing secret is read" (scripts/audit3-workflows.test.mjs): .github/workflows/release.yml
// compiles in jobs that read no secret and can only read, and signs and attaches in jobs that compile
// nothing and take from an artifact only what they expect. Five classes.
//
//   node --test scripts/fix3-release-jobs.test.mjs
//
//   PASSING   no job of the three workflows compiles with a secret or a token that can write, and the
//             release still receives the nine files of the convention, each attested, with each
//             route's settings or none;
//   BREAKING  what a job that compiles could slip into an artifact is refused by the job that takes it,
//             the steps' own scripts run here: Tauri's command line of other bytes or with no SHA-256
//             written, a folder of the command line with a file more, one less or a link, a window
//             artifact with a file more or a link, an artifact that would put a file of its own in the
//             tag's source;
//   NEUTRAL   the scripts of 0.1.2 that build, sign and attach are there unchanged, but for the few
//             this correction and the notices change on purpose; no job that compiles runs gh; every
//             artifact is refused empty and kept one day;
//   INVERSE   from the release back to the builds: every artifact a job that signs takes is uploaded
//             by a job it waits for, the files it expects are those the build put there, and the one
//             program it runs is checked against the output of the job that built it;
//   DERIVED   the workflow's header, docs/RELEASING.md and CODE-SIGNING-POLICY.md say what the jobs do;
//             no current text rests on a step as the boundary.

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { ROOT } from './repo-checks.mjs';
import { CONVENTION_FILES, SETTINGS, attestedFiles, interpolate, isolationFindings, parseYaml, publishedFiles, readWorkflow, simulate } from './release-signing.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const TEXT = readWorkflow();
const DOC = parseYaml(TEXT);
/** The workflow before this correction: main at 91a68d0, where the third audit's corrections start. */
const BEFORE = parseYaml(execFileSync('git', ['-C', ROOT, 'show', '91a68d0:.github/workflows/release.yml'], { encoding: 'utf8' }));
const stepOf = (job, start) => DOC.jobs[job].steps.find((s) => (s.name ?? '').startsWith(start));
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const HAS_SHASUM = existsSync('/usr/bin/shasum');

/** A step's script run by bash -e (as GitHub runs it) in a folder of its own, with the variables given;
 * `look` reads the folder afterwards, before it is removed. */
function runStep(script, { env = {}, before, look } = {}) {
    const dir = mkdtempSync(join(tmpdir(), 'fix3-jobs-'));
    try {
        const work = join(dir, 'work');
        const temp = join(dir, 'temp');
        mkdirSync(work);
        mkdirSync(temp);
        before?.({ dir, work, temp });
        const r = spawnSync('bash', ['-e', '-c', script], { cwd: work, encoding: 'utf8', env: { PATH: process.env.PATH, RUNNER_TEMP: temp, GITHUB_PATH: join(dir, 'path'), ...env } });
        const at = (f) => join(work, f);
        const files = {
            exists: (f) => existsSync(at(f)),
            read: (f) => readFileSync(at(f), 'utf8'),
            mode: (f) => execFileSync('stat', process.platform === 'darwin' ? ['-f', '%Lp', at(f)] : ['-c', '%a', at(f)], { encoding: 'utf8' }).trim(),
        };
        return { status: r.status, stderr: r.stderr, stdout: r.stdout, path: existsSync(join(dir, 'path')) ? readFileSync(join(dir, 'path'), 'utf8') : '', seen: look?.(files) };
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

/** A tar made of the files given (path -> text) and symbolic links (path -> target), in `dir`. */
function makeTar(dir, tarPath, { files = {}, links = {} }, members) {
    const src = mkdtempSync(join(tmpdir(), 'fix3-tar-'));
    try {
        for (const [p, text] of Object.entries(files)) {
            mkdirSync(join(src, p, '..'), { recursive: true });
            writeFileSync(join(src, p), text);
        }
        for (const [p, target] of Object.entries(links)) {
            mkdirSync(join(src, p, '..'), { recursive: true });
            symlinkSync(target, join(src, p));
        }
        mkdirSync(join(tarPath, '..'), { recursive: true });
        execFileSync('tar', ['-cf', tarPath, '-C', src, ...members]);
    } finally {
        rmSync(src, { recursive: true, force: true });
    }
}

// ---- PASSING

test('PASSING: no job of the three workflows compiles with a secret or a token that can write, and the release still receives the nine files of the convention, each attested, with each route or none', () => {
    for (const name of ['release', 'ci', 'desktop', 'pages']) assert.deepEqual(isolationFindings(parseYaml(read(`.github/workflows/${name}.yml`))), [], name);
    for (const [label, settings] of Object.entries(SETTINGS)) {
        const runs = simulate(DOC, settings);
        assert.deepEqual(publishedFiles(runs), CONVENTION_FILES, label);
        assert.deepEqual(attestedFiles(runs), CONVENTION_FILES, label);
    }
    // Each job that attaches waits for the job that builds what it attaches, and the sums for both.
    assert.deepEqual([DOC.jobs.cli.needs].flat(), ['release', 'cli-build']);
    assert.deepEqual([DOC.jobs.window.needs].flat(), ['release', 'window-build', 'tauri-cli']);
    assert.deepEqual([DOC.jobs.sums.needs].flat(), ['release', 'cli', 'window']);
    for (const id of ['cli-build', 'window-build', 'tauri-cli']) assert.equal(DOC.jobs[id].needs, 'release', `${id} starts once the release job has checked the tag and the settings`);
});

// ---- BREAKING

test('BREAKING: Tauri\'s command line runs beside the Apple secrets only under the SHA-256 its job wrote: other bytes, no SHA-256 or a SHA-256 that is not one stop the job', { skip: !HAS_SHASUM && 'no /usr/bin/shasum' }, () => {
    const step = stepOf('window', 'macOS, Tauri\'s command line run only under the SHA-256');
    const binary = 'the bytes of cargo-tauri as the job tauri-cli built them\n';
    const put = (bytes) => ({ temp }) => {
        mkdirSync(join(temp, 'tauri-cli'));
        writeFileSync(join(temp, 'tauri-cli', 'cargo-tauri'), bytes);
    };
    const good = runStep(step.run, { env: { TAURI_CLI_SHA256: sha256(binary) }, before: put(binary) });
    assert.equal(good.status, 0, good.stderr);
    assert.match(good.path, /tauri-cli\n$/, 'its folder is added to the PATH');
    const swapped = runStep(step.run, { env: { TAURI_CLI_SHA256: sha256(binary) }, before: put('another program, put in the artifact by a job that compiles\n') });
    assert.notEqual(swapped.status, 0);
    assert.equal(swapped.path, '', 'nothing added to the PATH');
    const none = runStep(step.run, { env: { TAURI_CLI_SHA256: '' }, before: put(binary) });
    assert.notEqual(none.status, 0);
    assert.match(none.stderr, /the job tauri-cli wrote no SHA-256/);
    const odd = runStep(step.run, { env: { TAURI_CLI_SHA256: `${sha256(binary)}  ../other` }, before: put(binary) });
    assert.notEqual(odd.status, 0);
});

test('BREAKING: the job cli takes from its artifact the eight files of the build and nothing else: a file more, a file less or a link stops it before anything is signed', () => {
    const step = stepOf('cli', 'Unpacked into dist');
    // The job gives the matrix's archive kind to its scripts as a variable (BMK-SURF-05).
    const script = step.run;
    const NAME = 'bmk-0.1.3-aarch64-apple-darwin';
    const eight = ['bmk', 'bmk-facts', 'bmk-custody', 'bmk-api', 'README.md', 'LICENSE-MIT', 'LICENSE-APACHE', 'THIRD-PARTY-LICENSES.txt'];
    const folder = (names) => Object.fromEntries(names.map((n) => [`${NAME}/${n}`, `${n}\n`]));
    const run = (content) => runStep(script, { env: { BMK_NAME: NAME, MATRIX_ARCHIVE: 'tar.gz' }, before: ({ work }) => makeTar(work, join(work, 'artifact', `${NAME}.tar`), content, [NAME]), look: (f) => f.exists(`dist/${NAME}/THIRD-PARTY-LICENSES.txt`) });
    const good = run({ files: folder(eight) });
    assert.equal(good.status, 0, good.stderr);
    assert.equal(good.seen, true, 'the notices are in the folder to sign and archive');
    const more = run({ files: { ...folder(eight), [`${NAME}/.profile`]: 'a file of its own\n' } });
    assert.notEqual(more.status, 0);
    assert.match(more.stderr, /the folder holds more than the build's files/);
    const less = run({ files: folder(eight.filter((n) => n !== 'THIRD-PARTY-LICENSES.txt')) });
    assert.notEqual(less.status, 0);
    assert.match(less.stderr, /THIRD-PARTY-LICENSES\.txt is not a plain file of the build/);
    const link = run({ files: folder(eight.filter((n) => n !== 'README.md')), links: { [`${NAME}/README.md`]: '/etc/hosts' } });
    assert.notEqual(link.status, 0);
    assert.match(link.stderr, /README\.md is not a plain file of the build/);
});

test('BREAKING: the job window attaches only the files of the convention its build made, each a plain file, and takes from the macOS artifact only the program and the notices, never a file of the tag\'s source', () => {
    // The job gives the version and the matrix's system to its scripts as variables (BMK-SURF-05).
    const check = stepOf('window', 'The files of the convention and nothing else').run;
    const runCheck = (systemName, options) => runStep(check, { ...options, env: { KIT_VERSION: '0.1.3', MATRIX_NAME: systemName } });
    const dmg = 'btc-migration-kit_0.1.3_macos_universal.dmg';
    const withDist = (files, links = {}) => ({ work }) => {
        mkdirSync(join(work, 'dist'));
        for (const f of files) writeFileSync(join(work, 'dist', f), `${f}\n`);
        for (const [f, t] of Object.entries(links)) symlinkSync(t, join(work, 'dist', f));
    };
    assert.equal(runCheck('macos', { before: withDist([dmg]) }).status, 0);
    assert.equal(runCheck('linux', { before: withDist(['btc-migration-kit_0.1.3_linux_amd64.AppImage', 'btc-migration-kit_0.1.3_linux_amd64.deb']) }).status, 0);
    const more = runCheck('macos', { before: withDist([dmg, 'notes.txt']) });
    assert.notEqual(more.status, 0);
    assert.match(more.stderr, /dist holds more than the build's files/);
    assert.notEqual(runCheck('macos', { before: withDist([], { [dmg]: '/etc/hosts' }) }).status, 0, 'a link in place of the disk image');
    assert.notEqual(runCheck('linux', { before: withDist(['btc-migration-kit_0.1.3_linux_amd64.deb']) }).status, 0, 'the AppImage missing');
    // The macOS artifact: the two files, plain, put where Tauri's packaging reads them; anything else
    // the tar holds stays out of the tag's source.
    const place = stepOf('window', 'macOS, the two files where Tauri\'s packaging reads them').run;
    const PROGRAM = 'desktop/src-tauri/target/universal-apple-darwin/release/bmk-desktop';
    const NOTICES = 'notices/THIRD-PARTY-LICENSES.txt';
    const CONFIG = 'desktop/src-tauri/tauri.conf.json';
    const run = (content, members) =>
        runStep(place, {
            before: ({ work, temp }) => {
                mkdirSync(join(work, 'desktop/src-tauri'), { recursive: true });
                writeFileSync(join(work, CONFIG), 'the configuration of the tag\n');
                makeTar(work, join(temp, 'window-macos', 'window-macos-build.tar'), content, members);
            },
            look: (f) => ({ program: f.exists(PROGRAM) ? f.read(PROGRAM) : null, mode: f.exists(PROGRAM) ? f.mode(PROGRAM) : null, notices: f.exists(NOTICES) ? f.read(NOTICES) : null, config: f.read(CONFIG) }),
        });
    const good = run({ files: { [PROGRAM]: 'the program\n', [NOTICES]: 'the notices\n', [CONFIG]: '{"build":{"beforeBundleCommand":"run something"}}\n' } }, [PROGRAM, NOTICES, CONFIG]);
    assert.equal(good.status, 0, good.stderr);
    assert.deepEqual(good.seen, { program: 'the program\n', mode: '755', notices: 'the notices\n', config: 'the configuration of the tag\n' }, 'a configuration in the artifact is never extracted over the tag\'s');
    const linked = run({ files: { [NOTICES]: 'the notices\n' }, links: { [PROGRAM]: '/etc/hosts' } }, [PROGRAM, NOTICES]);
    assert.notEqual(linked.status, 0);
    assert.match(linked.stderr, /bmk-desktop is not a plain file of the build/);
    assert.equal(linked.seen.program, null, 'nothing put in place');
});

// ---- NEUTRAL

test('NEUTRAL: the scripts that built, signed and attached before this correction are there unchanged, but for those it and the notices change on purpose; no job that compiles runs gh; every artifact is refused empty and kept one day', () => {
    const now = new Set(Object.values(DOC.jobs).flatMap((j) => (j.steps ?? []).map((s) => s.run).filter(Boolean)));
    const changed = {
        'The four programs, the README and the licences, in one folder': 'the notices added to the folder',
        'macOS, Developer ID, the hardened runtime of the signed build (only with the Apple secrets)': 'the build no longer takes the hardened runtime: a constant of the job window',
        'Build the window': 'the same build, without the configuration of the signing',
        'Package the window, unsigned (without the Apple secrets, and on Windows and Linux)': 'the notices as a resource',
        'macOS, Developer ID, the window packaged and signed, without notarization (only with the signing secrets and not the notary key)': 'the notices as a resource',
        'macOS, Developer ID and notarization, the window packaged, signed and notarized (only with the Apple secrets)': 'the notices as a resource',
        'Create the draft release, unless it exists': 'a published release refused',
        'Archive and attach': 'the repository named: the job checks out nothing (the first run of v0.1.3 stopped there)',
        'Attach': 'the repository named: the job checks out nothing but the macOS signing configuration, under a condition',
    };
    // BMK-SURF-05 (69f58d2): no script expands ${{ }} any more; the matrix's fields and the release's
    // version reach it as the job's variables. A script so changed, and in nothing else, still counts as
    // there: the one before, each expression replaced by its variable, is a script of the workflow now.
    const withVariables = (step) => step.run.replace(/\$\{\{ (?:matrix\.(\w+)|needs\.release\.outputs\.version) \}\}/g, (expression, field) => {
        const variable = field ? `MATRIX_${field.toUpperCase()}` : 'KIT_VERSION';
        if (step.shell === 'pwsh') {
            return `$($env:${variable})`;
        }
        return `\${${variable}}`;
    });
    const missing = [];
    const madeVariables = [];
    for (const [id, job] of Object.entries(BEFORE.jobs)) {
        for (const s of job.steps ?? []) {
            if (!s.run || now.has(s.run) || changed[s.name]) {
                continue;
            }
            const scriptWithVariables = withVariables(s);
            if (scriptWithVariables !== s.run && now.has(scriptWithVariables)) {
                madeVariables.push(`${id}: ${s.name}`);
                continue;
            }
            missing.push(`${id}: ${s.name ?? s.run.slice(0, 40)}`);
        }
    }
    assert.deepEqual(missing, [], 'every other script is there, byte for byte');
    assert.equal(madeVariables.length, 9, `the scripts BMK-SURF-05 gave variables: ${madeVariables.join('; ')}`);
    for (const script of now) {
        assert.ok(!script.includes('${{'), `no expression in a script: ${script.slice(0, 60)}`);
    }
    for (const [name, why] of Object.entries(changed)) assert.ok(why && Object.values(BEFORE.jobs).some((j) => (j.steps ?? []).some((s) => s.name === name)), `${name}: a step of the workflow before`);
    for (const id of ['cli-build', 'window-build', 'tauri-cli']) {
        assert.ok(!DOC.jobs[id].steps.some((s) => /(^|[\s;&|(])gh /m.test(s.run ?? '') || Object.keys(s.env ?? {}).includes('GH_TOKEN')), `${id} runs no gh`);
    }
    const uploads = Object.values(DOC.jobs).flatMap((j) => j.steps ?? []).filter((s) => /^actions\/upload-artifact@/.test(s.uses ?? ''));
    assert.equal(uploads.length, 6, 'cli-build, window-build (two), tauri-cli, and SignPath\'s two in cli and window');
    for (const u of uploads) {
        assert.equal(u.with['if-no-files-found'], 'error', u.name);
        assert.equal(String(u.with['retention-days']), '1', u.name);
    }
});

// ---- INVERSE

test('INVERSE: every artifact a job that signs takes is uploaded by a job it waits for, the files it expects are those the build put there, and Tauri\'s command line is checked against the output of the job that built it', () => {
    const entries = (job) => job.strategy?.matrix?.include ?? [{}];
    const ctx = (job, entry) => ({ matrix: entry, env: {}, runner: {}, needs: { release: { outputs: { version: 'X.Y.Z' } } } });
    const uploaded = new Map();
    for (const [id, job] of Object.entries(DOC.jobs)) {
        for (const entry of entries(job)) for (const s of job.steps ?? []) if (/^actions\/upload-artifact@/.test(s.uses ?? '')) uploaded.set(interpolate(s.with.name, ctx(job, entry)), id);
    }
    let taken = 0;
    for (const id of ['cli', 'window']) {
        const job = DOC.jobs[id];
        for (const entry of entries(job)) {
            for (const s of job.steps.filter((x) => /^actions\/download-artifact@/.test(x.uses ?? ''))) {
                const name = interpolate(s.with.name, ctx(job, entry));
                assert.ok([job.needs].flat().includes(uploaded.get(name)), `${id} takes ${name}, uploaded by ${uploaded.get(name)}, a job it waits for`);
                taken++;
            }
        }
    }
    assert.equal(taken, 4 + 3 * 3, 'cli: its folder on four targets; window: its files, Tauri\'s command line and the macOS program, on three systems');
    // The eight files the job cli expects are those cli-build puts in the folder.
    const folder = DOC.jobs['cli-build'].steps.find((s) => /for b in /.test(s.run ?? '')).run;
    const built = [...(/for b in ([^;]+);/.exec(folder)[1].split(' ')), ...(/cp ([^"]+) "dist\/\$BMK_NAME\/"\n/.exec(folder)[1].split(' ')), /--licences cli "dist\/\$BMK_NAME\/([^"]+)"/.exec(folder)[1]];
    const expected = /BUILT="([^"]+)"/.exec(stepOf('cli', 'Unpacked into dist').run)[1].replaceAll('$EXE', '').split(' ');
    assert.deepEqual([...expected].sort(), [...built].sort());
    // The two files the job window takes are those window-build packs.
    const packed = DOC.jobs['window-build'].steps.find((s) => /tar -cf window-macos-build\.tar/.test(s.run ?? '')).run.trim().split(' ').slice(3);
    const place = stepOf('window', 'macOS, the two files where Tauri\'s packaging reads them').run;
    assert.deepEqual([/PROGRAM=(\S+)/.exec(place)[1], /NOTICES=(\S+)/.exec(place)[1]], packed);
    // Tauri's command line: the SHA-256 is an output of the job that built it, of the file it uploads.
    const tauri = DOC.jobs['tauri-cli'];
    assert.equal(tauri.outputs.sha256, '${{ steps.sum.outputs.sha256 }}');
    const sum = tauri.steps.find((s) => s.id === 'sum').run;
    const file = tauri.steps.find((s) => /^actions\/upload-artifact@/.test(s.uses ?? '')).with.path.replace('${{ runner.temp }}', '$RUNNER_TEMP');
    assert.ok(sum.includes(`shasum -a 256 "${file}"`), 'the file hashed is the file uploaded');
    assert.equal(stepOf('window', 'macOS, Tauri\'s command line run only under the SHA-256').env.TAURI_CLI_SHA256, '${{ needs.tauri-cli.outputs.sha256 }}');
    assert.equal(tauri.strategy, undefined, 'one job, one output: no matrix whose entries would overwrite it');
});

// ---- DERIVED

test('DERIVED: the workflow\'s header, docs/RELEASING.md and CODE-SIGNING-POLICY.md say what the jobs do, and no current text rests on a step as the boundary', () => {
    const header = TEXT.slice(0, TEXT.indexOf('\nname: release'));
    for (const words of ['(cli-build,\n# window-build, tauri-cli)', 'compile nothing', 'a step is no boundary', 'its SHA-256 is the one that job wrote']) assert.ok(header.includes(words), words);
    const releasing = read('docs/RELEASING.md').replace(/\s+/g, ' ');
    for (const words of ['`cli-build`', '`window-build`', '`tauri-cli`', 'a step is no boundary', 'no job that compiles reading a secret (not even whether one is set) or holding a token that can write', 'only the plain files it expects']) assert.ok(releasing.includes(words), words);
    assert.ok(!releasing.includes('no signing secret given to a step that compiles or to one before it in its job'), 'the step-level rule of 0.1.2 is gone from the guide');
    const policy = read('CODE-SIGNING-POLICY.md').replace(/\s+/g, ' ');
    assert.ok(policy.includes('in jobs that compile nothing; the jobs that compile, where the build scripts and procedural macros of every crate run, read no secret and hold a token that can only read'));
    assert.match(read('scripts/release-signing.mjs'), /isolated {4}no job that compiles reads a secret or holds a token that can write/);
    // "no signing secret within reach" is left in the notes of 0.1.2 only, the text of that release as
    // published (scripts/audit3-published.test.mjs holds them equal to the tag's).
    const within = execFileSync('git', ['-C', ROOT, 'grep', '-l', 'no signing secret within reach', '--', '*.md', 'web/i18n', 'docs'], { encoding: 'utf8' }).trim().split('\n');
    assert.deepEqual(within, ['docs/release-notes-0.1.2.md']);
});
