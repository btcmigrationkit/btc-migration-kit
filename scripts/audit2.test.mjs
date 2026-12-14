// Security audit of 2026-12-13 (second): the workflows and the window's shell, each verdict held
// here (node --test scripts/audit2.test.mjs, step `repo` of scripts/ci.sh). Five classes.
//
//   PASSING   a release tag that is not the kit's version stops the release, and no character of a
//             tag reaches a shell as code (RED on 0.1.1 for a dispatched tag of two lines, which
//             made its version a text with quotes; fixed: the tag is held to v<digits>.<digits>.<digits>
//             and Cargo.toml's line compared as a fixed string);
//   BREAKING  the job token, which can write the release, reached every step of release.yml, the
//             builds among them (the build scripts and procedural macros of every crate compiled),
//             and every checkout left it in .git/config: RED on 0.1.1, fixed (the token is given to
//             the steps that run gh only, every checkout sets persist-credentials: false);
//   NEUTRAL   no script of any workflow writes into its text a value that a pusher, a pull request
//             or a dispatcher chooses: such values reach scripts through the environment;
//   INVERSE   the window asks for no right beyond Tauri's core defaults: no updater, no shell, no
//             opener, no file system or HTTP plugin, and its page opens no address and navigates
//             nowhere;
//   DERIVED   the Developer ID certificate and the notary key reach no build: the jobs that compile
//             name no secret, and the window is built with none (cargo tauri build --no-bundle, job
//             window-build), then packaged and signed by Tauri (cargo tauri bundle) in the job
//             window, which compiles nothing. The residual risk of the audit's report (finding 16,
//             the secrets written for the window's build, Tauri signing while it built), closed;
//             the third audit's (a later step of the building job signing), closed too.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ROOT } from './repo-checks.mjs';
import { parseYaml } from './release-signing.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const WORKFLOWS = ['ci.yml', 'desktop.yml', 'pages.yml', 'release.yml'].map((f) => ({ file: f, doc: parseYaml(read(`.github/workflows/${f}`)) }));
const RELEASE = WORKFLOWS.find((w) => w.file === 'release.yml').doc;
const steps = (doc) => Object.entries(doc.jobs ?? {}).flatMap(([id, job]) => (job.steps ?? []).map((step, index) => ({ id, job, step, index })));
const TOKEN = /\$\{\{\s*(github\.token|secrets\.GITHUB_TOKEN)\s*\}\}/;

/** Where a workflow gives the job token to a step that does not run gh, or keeps it after a checkout. */
export function tokenFindings(file, doc) {
    const out = [];
    for (const [k, v] of Object.entries(doc.env ?? {})) if (TOKEN.test(String(v))) out.push(`${file}: the workflow gives the job token to every step (${k})`);
    for (const [id, job] of Object.entries(doc.jobs ?? {})) {
        for (const [k, v] of Object.entries(job.env ?? {})) if (TOKEN.test(String(v))) out.push(`${file}: the job ${id} gives the job token to every step (${k})`);
    }
    for (const { id, step, index } of steps(doc)) {
        const name = `${file}: ${id}, step ${index + 1} ${step.name ?? step.uses ?? ''}`.trim();
        const runsGh = /(^|[\s;&|(])gh /m.test(step.run ?? '');
        const given = Object.values(step.env ?? {}).some((v) => TOKEN.test(String(v)));
        if (given && !runsGh) out.push(`${name}: given the job token, without running gh`);
        if (runsGh && !given && !Object.values(doc.env ?? {}).some((v) => TOKEN.test(String(v)))) out.push(`${name}: runs gh without the token`);
        if (/^actions\/checkout@/.test(step.uses ?? '') && String(step.with?.['persist-credentials']) !== 'false') {
            out.push(`${name}: a checkout that keeps the job token in .git/config`);
        }
    }
    return out;
}

test('BREAKING: the job token reaches the steps that run gh only, and no checkout leaves it in .git/config', () => {
    const found = WORKFLOWS.flatMap(({ file, doc }) => tokenFindings(file, doc));
    assert.deepEqual(found, []);
    // The traps the rule must catch: the token given to the whole workflow, as 0.1.1 did, and a
    // checkout that keeps it.
    const trapped = structuredClone(RELEASE);
    trapped.env = { ...(trapped.env ?? {}), GH_TOKEN: '${{ github.token }}' };
    assert.ok(tokenFindings('release.yml', trapped).some((f) => /gives the job token to every step/.test(f)));
    const kept = structuredClone(RELEASE);
    kept.jobs['cli-build'].steps[0].with = { ref: 'refs/tags/${{ env.TAG }}' };
    assert.ok(tokenFindings('release.yml', kept).some((f) => /keeps the job token/.test(f)));
});

/** The version step of the release job, run by bash in the repository with TAG set; its output. */
function versionStep(tag) {
    const step = RELEASE.jobs.release.steps.find((s) => s.id === 'version');
    const dir = mkdtempSync(join(tmpdir(), 'bmk-audit2-'));
    const output = join(dir, 'output');
    const marker = join(dir, 'ran');
    const r = spawnSync('bash', ['-eo', 'pipefail', '-c', step.run], {
        cwd: ROOT,
        encoding: 'utf8',
        env: { PATH: process.env.PATH, TAG: tag.replaceAll('MARKER', marker), GITHUB_OUTPUT: output },
    });
    const out = { status: r.status, output: existsSync(output) ? readFileSync(output, 'utf8') : '', ran: existsSync(marker) };
    rmSync(dir, { recursive: true, force: true });
    return out;
}

test('PASSING: a tag that is not the kit\'s version stops the release, and nothing of a tag runs as code', () => {
    const version = /^version = "([^"]+)"$/m.exec(read('Cargo.toml'))[1];
    const ok = versionStep(`v${version}`);
    assert.equal(ok.status, 0);
    assert.equal(ok.output, `version=${version}\n`);
    const [major, minor, patch] = version.split('.');
    for (const tag of [
        `v${major}.${minor}.${Number(patch) + 1}`,
        `v${version}0`,
        `v${version}-rc.1`,
        `v${major}.${minor}.${patch}.`,
        `v${major}x${minor}.${patch}`,
        `v${version}$(touch MARKER)`,
        `v${version}\`touch MARKER\``,
        `v${version}";touch MARKER;"`,
        `v${version}\ntouch MARKER`,
        // A dispatched tag may hold a line end: a second line that repeats the version line made
        // grep match, and the first line, quotes and all, became the version (RED on 0.1.1).
        `v${version}";touch MARKER;"\nversion = "${version}`,
        `${version}`,
    ]) {
        const r = versionStep(tag);
        assert.notEqual(r.status, 0, JSON.stringify(tag));
        assert.equal(r.output, '', JSON.stringify(tag));
        assert.equal(r.ran, false, `${JSON.stringify(tag)} ran a command`);
    }
});

/** The ${{ }} expressions of a script text that a pusher, a pull request or a dispatcher chooses. */
export function chosenInScripts(doc) {
    const out = [];
    const chosen = /^(github\.(event|head_ref|ref_name|ref\b|base_ref|actor|triggering_actor)|inputs\.)/;
    for (const { id, step, index } of steps(doc)) {
        for (const m of (step.run ?? '').matchAll(/\$\{\{\s*([\s\S]*?)\s*\}\}/g)) {
            if (chosen.test(m[1]) || /\bgithub\.event\b|\binputs\./.test(m[1])) out.push(`${id}, step ${index + 1}: ${m[1]}`);
        }
    }
    return out;
}

test('NEUTRAL: no script of any workflow writes a branch, a tag, a title or an input into its text', () => {
    for (const { file, doc } of WORKFLOWS) assert.deepEqual(chosenInScripts(doc), [], file);
    // The one value derived from the tag that scripts read in their text is the version, which the
    // version step holds to Cargo.toml's (above).
    const inScripts = new Set(steps(RELEASE).flatMap(({ step }) => [...(step.run ?? '').matchAll(/\$\{\{\s*([^}]+?)\s*\}\}/g)].map((m) => m[1])));
    for (const e of inScripts) assert.match(e, /^(matrix\.[a-z]+|needs\.release\.outputs\.version)$/, e);
    const trap = structuredClone(RELEASE);
    trap.jobs.release.steps[0].run = 'echo "${{ github.event.inputs.tag }}"';
    assert.equal(chosenInScripts(trap).length, 1);
});

test('INVERSE: the window asks for no right beyond the core defaults and its page opens no address', () => {
    const cargo = read('desktop/src-tauri/Cargo.toml');
    const plugins = [...cargo.matchAll(/^(tauri-plugin-[a-z-]+)\s*=/gm)].map((m) => m[1]);
    assert.deepEqual(plugins, ['tauri-plugin-dialog'], 'the plugins the window links');
    assert.doesNotMatch(cargo, /features = \[[^\]]*"(shell-open|devtools|protocol-asset)"/);
    const conf = JSON.parse(read('desktop/src-tauri/tauri.conf.json'));
    assert.equal(conf.plugins, undefined, 'no plugin configured: no updater');
    assert.equal(conf.bundle.createUpdaterArtifacts, undefined);
    assert.equal(conf.app.security.dangerousDisableAssetCspModification, undefined);
    assert.equal(conf.app.windows.length, 1);
    assert.equal(conf.app.windows[0].url, undefined, 'the window shows its own page');
    const csp = conf.app.security.csp;
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval|https?:\/\/(?!ipc\.localhost)|\*/, csp);
    const capability = JSON.parse(read('desktop/src-tauri/capabilities/default.json'));
    assert.deepEqual(capability.permissions, ['core:default']);
    assert.equal(capability.remote, undefined, 'no remote page is given the commands');
    for (const f of readdirSync(join(ROOT, 'desktop/ui')).filter((f) => f.endsWith('.js') || f.endsWith('.html'))) {
        const text = read(`desktop/ui/${f}`);
        assert.doesNotMatch(text, /window\.open\(|location\s*=|location\.(href|assign|replace)|href\s*=\s*["'`]https?:/, `${f} opens an address`);
    }
});

test('DERIVED: the Apple secrets reach no build: the jobs that compile name none, the jobs that read them compile nothing, the window built by one job and packaged and signed by Tauri in another', () => {
    // A secret's value (not whether it is set, which the jobs' SIGN_MACOS and NOTARIZE_MACOS read).
    const apple = /\$\{\{\s*secrets\.APPLE_(CERTIFICATE|CERTIFICATE_PASSWORD|SIGNING_IDENTITY|API_PRIVATE_KEY)\s*\}\}/;
    const compiles = (job) => (job.steps ?? []).some((s) => /cargo (tauri build|build|install|test)/.test(s.run ?? ''));
    const building = Object.entries(RELEASE.jobs).filter(([, job]) => compiles(job));
    assert.deepEqual(building.map(([id]) => id), ['cli-build', 'window-build', 'tauri-cli']);
    // Not even whether one is set: the runner of a job receives every secret the job names.
    for (const [id, job] of building) assert.doesNotMatch(JSON.stringify(job), /secrets\./, `${id} compiles and names a secret`);
    // The command line: signed by the job cli, after it unpacked the folder cli-build made.
    const cli = RELEASE.jobs.cli.steps;
    const unpacked = cli.findIndex((s) => /tar -xf "artifact\/\$BMK_NAME\.tar"/.test(s.run ?? ''));
    const firstSecret = cli.findIndex((s) => Object.values(s.env ?? {}).some((v) => apple.test(String(v))));
    assert.ok(unpacked >= 0 && firstSecret > unpacked, 'an Apple secret is read before the build\'s folder is there');
    assert.ok(!Object.values(RELEASE.jobs.cli.env ?? {}).some((v) => apple.test(String(v))));
    // The window: built with no secret (cargo tauri build --no-bundle) by window-build, then packaged
    // by Tauri (cargo tauri bundle), which compiles nothing, in the steps of the job window that
    // receive the certificate, its password and the notary key. No step writes a secret to
    // $GITHUB_ENV for the steps after it.
    const build = RELEASE.jobs['window-build'].steps.find((s) => /cargo tauri build/.test(s.run ?? ''));
    assert.ok(build && /--no-bundle/.test(build.run), 'the window is built without its packaging');
    const win = RELEASE.jobs.window.steps;
    const holders = win.filter((s) => Object.values(s.env ?? {}).some((v) => apple.test(String(v))));
    assert.ok(holders.length > 0, 'the window is signed with the Apple secrets');
    for (const s of holders) {
        assert.doesNotMatch(s.run ?? '', /cargo (tauri build|build|install|test)/, `${s.name}: compiles nothing`);
        assert.match(s.if, /env\.SIGN_MACOS == 'true'/);
        assert.match(s.if, /matrix\.name == 'macos'/);
    }
    assert.ok(holders.some((s) => /cargo tauri bundle/.test(s.run ?? '')), 'Tauri packages and signs in a step that holds them');
    assert.ok(!win.some((s) => /GITHUB_ENV/.test(s.run ?? '') && /APPLE_(CERTIFICATE|API_KEY_PATH|API_PRIVATE_KEY)/.test(s.run ?? '')), 'no secret written for the next steps');
});
