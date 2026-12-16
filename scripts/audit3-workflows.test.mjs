// Audit 3, perimeter "publication": the three workflows, beyond what scripts/release-signing.test.mjs,
// scripts/audit-kit.test.mjs and scripts/audit2.test.mjs already hold (actions pinned, the token and
// the secrets given to the right steps, no pushed value written into a script).
//
//   node --test scripts/audit3-workflows.test.mjs
//
// Three of these tests were RED on b975955; each now starts with what 0.1.3 fixed. The workflows are read
// with the reader of scripts/release-signing.mjs; nothing is run on GitHub.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { COMPILES, parseYaml } from './release-signing.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const workflowText = (name) => readFileSync(join(ROOT, '.github', 'workflows', `${name}.yml`), 'utf8');
const workflow = (name) => parseYaml(workflowText(name));
const record = (name) => JSON.parse(readFileSync(join(ROOT, 'scripts', 'audit3-data', name), 'utf8'));

// Fixed in 0.1.3: every checkout of release.yml names the tag in full, `ref: refs/tags/${{ env.TAG }}`
// (jobs release, cli-build, window-build, and window for the signed packaging of the macOS window), and
// scripts/release-signing.mjs refuses any other (rule `checkout`). actions/checkout, at the commit the
// workflow pins (d23441a, src/ref-helper.ts, lines 52 to 58 and 119 to 124), took a branch named like
// the tag before the tag. The jobs that read the sources are four since the builds left the jobs that
// sign (finding "no job that compiles holds a token that can write" below): the count is now their list.
test('BREAKING: the release workflow checks out the tag by its full name, so that a branch of the same name is never what it builds', () => {
    const refs = [];
    for (const [name, job] of Object.entries(workflow('release').jobs)) {
        for (const step of job.steps) if (/^actions\/checkout@/.test(step.uses ?? '')) refs.push(`${name}: ${step.with?.ref}`);
    }
    assert.deepEqual(refs.map((ref) => ref.split(':')[0]), ['release', 'cli-build', 'window-build', 'window'], 'the jobs that read the sources: the release, the two builds, the signed packaging of the window');
    assert.deepEqual(refs.filter((ref) => !/: refs\/tags\//.test(ref)), [], 'checked out by a bare name, which actions/checkout resolves to a branch first');
});

// Fixed in 0.1.3: release.yml builds in jobs that read no secret and whose token can only read
// (cli-build, window-build, `contents: read`; tauri-cli, no permission), which hand their files on as
// artifacts of the run; the jobs that read a signing secret or write the release (release, cli, window,
// sums) compile nothing, take from an artifact only the plain files they expect, and run Tauri's
// command line only under the SHA-256 the job tauri-cli wrote. scripts/release-signing.mjs refuses a
// job that compiles with a secret or a token that can write (rule `isolated`, which refuses the
// workflow of v0.1.2). GitHub, as quoted when this was found: "the GITHUB_TOKEN and any referenced
// secrets can be harvested by a determined attacker"
// (https://docs.github.com/en/actions/concepts/security/compromised-runners, read on 2026-12-13).
test('BREAKING: no job that compiles holds a token that can write, nor a job where a signing secret is read', () => {
    const found = [];
    for (const name of ['release', 'ci', 'desktop', 'pages']) {
        const doc = workflow(name);
        for (const [id, job] of Object.entries(doc.jobs)) {
            if (!job.steps.some((step) => COMPILES.test(step.run ?? ''))) continue;
            const permissions = job.permissions ?? doc.permissions ?? {};
            const writes = Object.entries(permissions).filter(([, level]) => level === 'write').map(([scope]) => scope);
            const secrets = [...new Set(JSON.stringify(job).match(/secrets\.[A-Z_]+/g) ?? [])];
            if (writes.length > 0) found.push(`${name}.yml, job ${id}: compiles with ${writes.join(', ')}: write`);
            if (secrets.length > 0) found.push(`${name}.yml, job ${id}: compiles, and ${secrets.length} secrets are read in the same job`);
        }
    }
    assert.deepEqual(found, []);
});

/** The step of the job `sums` that downloads the release's files and writes SHA256SUMS, as a script. */
function sumsScript() {
    const step = workflow('release').jobs.sums.steps.find((s) => /sha256sum/.test(s.run ?? ''));
    return step.run;
}
/**
 * That step run here in an empty folder, `gh` and `sha256sum` replaced by two small programs: the
 * release is a folder of files, a download copies them, an upload or a deletion changes them and is
 * written in a journal.
 */
function runSums(extraFiles) {
    const dir = mkdtempSync(join(tmpdir(), 'audit3-sums-'));
    try {
        const release = join(dir, 'release');
        const bin = join(dir, 'bin');
        const work = join(dir, 'work');
        for (const d of [release, bin, work]) mkdirSync(d);
        const names = ['btc-migration-kit_0.1.2_macos_universal.dmg', 'btc-migration-kit_0.1.2_windows_x64-setup.exe', 'btc-migration-kit_0.1.2_linux_amd64.AppImage', 'btc-migration-kit_0.1.2_linux_amd64.deb', 'bmk-0.1.2-aarch64-apple-darwin.tar.gz', 'bmk-0.1.2-x86_64-apple-darwin.tar.gz', 'bmk-0.1.2-x86_64-unknown-linux-gnu.tar.gz', 'bmk-0.1.2-x86_64-pc-windows-msvc.zip'];
        for (const name of names) writeFileSync(join(release, name), `the bytes of ${name}, built again\n`);
        writeFileSync(join(release, 'SHA256SUMS'), 'the sums of an earlier run\n');
        for (const name of extraFiles) writeFileSync(join(release, name), `a signature of the sums of an earlier run\n`);
        writeFileSync(join(bin, 'gh'), `#!/bin/bash
echo "gh $*" >> "$JOURNAL"
case "$1 $2" in
  "release download") cp "$RELEASE"/* . ;;
  "release delete-asset") rm "$RELEASE/$4" ;;
  "release upload") cp "$4" "$RELEASE/" ;;
  *) echo "gh: not expected: $*" >&2; exit 64 ;;
esac
`);
        writeFileSync(join(bin, 'sha256sum'), '#!/bin/bash\nexec /usr/bin/shasum -a 256 "$@"\n');
        for (const name of ['gh', 'sha256sum']) chmodSync(join(bin, name), 0o755);
        if (!existsSync('/usr/bin/shasum')) return null;
        // GitHub runs a step's script with `bash -e` when the job names no shell.
        const r = spawnSync('bash', ['-e', '-c', sumsScript()], {
            cwd: work,
            encoding: 'utf8',
            // The job gives the version to its script as a variable (BMK-SURF-05).
            env: { PATH: `${bin}:/usr/bin:/bin`, KIT_VERSION: '0.1.2', TAG: 'v0.1.2', GITHUB_REPOSITORY: 'btcmigrationkit/btc-migration-kit', GH_TOKEN: 'none', RELEASE: release, JOURNAL: join(dir, 'journal') },
        });
        return { status: r.status, stderr: r.stderr, journal: readFileSync(join(dir, 'journal'), 'utf8').trim().split('\n'), sums: readFileSync(join(release, 'SHA256SUMS'), 'utf8') };
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

test('NEUTRAL: run again on a release signed with the one key the workflow knows, the sums step takes that signature off and writes the sums of the eight files again', (t) => {
    const run = runSums(['SHA256SUMS.minisig']);
    if (!run) return t.skip('no /usr/bin/shasum on this machine');
    assert.equal(run.status, 0, run.stderr);
    assert.ok(run.journal.includes('gh release delete-asset v0.1.2 SHA256SUMS.minisig --repo btcmigrationkit/btc-migration-kit --yes'));
    assert.equal(run.sums.trimEnd().split('\n').length, 8);
    assert.match(run.sums, /^[0-9a-f]{64}  btc-migration-kit_0\.1\.2_macos_universal\.dmg$/m);
});

// Fixed in 0.1.3: the sums step takes SHA256SUMS.minisig2 off as it does SHA256SUMS.minisig (540f940,
// merged by 36bd3ee), and the job release refuses a release already published, before anything is
// built: a run, by hand or by a tag pushed again, never replaces its files
// (scripts/fix3-release-runs.test.mjs).
test('BREAKING: run again on a release that carries both signatures, as v0.1.2 does, the sums step takes both off and writes the sums again', (t) => {
    const attached = record('release.json').assets.map((a) => a.name).filter((n) => n.startsWith('SHA256SUMS.'));
    assert.deepEqual(attached, ['SHA256SUMS.minisig', 'SHA256SUMS.minisig2'], 'what v0.1.2 carries');
    const run = runSums(attached);
    if (!run) return t.skip('no /usr/bin/shasum on this machine');
    assert.equal(run.status, 0, `the step stops: ${run.stderr.trim()}; the journal: ${run.journal.join(' | ')}`);
    assert.equal(run.sums.trimEnd().split('\n').length, 8);
});

test('DERIVED: no workflow runs on an event that gives a fork\'s code a token or a secret, the CI reads no secret and writes nothing, and the site is built by a job that can only read', () => {
    const triggers = Object.fromEntries(['release', 'ci', 'desktop', 'pages'].map((name) => [name, Object.keys(workflow(name).on).sort()]));
    assert.deepEqual(triggers, { release: ['push', 'workflow_dispatch'], ci: ['pull_request', 'push'], desktop: ['pull_request', 'push'], pages: ['workflow_run'] });
    for (const name of ['ci', 'desktop', 'pages']) assert.doesNotMatch(workflowText(name), /secrets\./, `${name}.yml reads no secret`);
    for (const name of ['ci', 'desktop']) {
        const doc = workflow(name);
        assert.deepEqual(doc.permissions, { contents: 'read' });
        for (const [id, job] of Object.entries(doc.jobs)) assert.equal(job.permissions, undefined, `${name}.yml, job ${id}: the workflow's read-only token`);
    }
    const pages = workflow('pages');
    assert.deepEqual(pages.permissions, {});
    assert.deepEqual(pages.jobs.build.permissions, { contents: 'read' });
    assert.ok(pages.jobs.build.steps.some((step) => step.run === 'node web/build.mjs'));
    assert.deepEqual(pages.jobs.deploy.permissions, { pages: 'write', 'id-token': 'write' });
    assert.ok(pages.jobs.deploy.steps.every((step) => !step.run), 'the job that can publish runs no script');
    // The repository's own settings, as recorded: a workflow that asks nothing gets a read-only token.
    const github = record('github.json');
    assert.deepEqual(github.workflow_permissions, { default_workflow_permissions: 'read', can_approve_pull_request_reviews: false });
    assert.deepEqual(github.pages_branches, ['main'], 'the environment github-pages deploys from main only');
});

/** Why the attempts of a release run are not accounted for: a job may be run again only if no machine ever took it. */
function rerunFaults(attempts, reruns) {
    const faults = [];
    for (let attempt = 1; attempt < attempts; attempt += 1) {
        if (!reruns.some((r) => r.attempt === attempt)) faults.push(`attempt ${attempt} is not told`);
    }
    for (const r of reruns) {
        if (r.attempt >= attempts) faults.push(`${r.job}: attempt ${r.attempt} is not before the one that published`);
        if (r.conclusion !== 'cancelled' || r.runner !== null || !r.said.some((line) => line.startsWith('The job was not acquired by Runner'))) {
            faults.push(`${r.job} ran again for another reason than a missing machine`);
        }
    }
    return faults;
}

const unpicked = { attempt: 1, job: 'window', conclusion: 'cancelled', runner: null, said: ['The job was not acquired by Runner of type hosted even after multiple attempts'] };

test('PASSING: a job no machine took may be run again, and the attempt is told', () => {
    assert.deepEqual(rerunFaults(2, [unpicked]), []);
});

test('BREAKING: a job that ran and failed, or an attempt nobody tells, is refused', () => {
    assert.deepEqual(rerunFaults(2, [{ ...unpicked, conclusion: 'failure', runner: 'GitHub Actions 7' }]), ['window ran again for another reason than a missing machine']);
    assert.deepEqual(rerunFaults(3, [unpicked]), ['attempt 2 is not told']);
});

test('NEUTRAL: a release published at its first attempt tells nothing', () => {
    assert.deepEqual(rerunFaults(1, []), []);
});

test('DERIVED: a rerun told after the attempt that published is refused', () => {
    assert.equal(rerunFaults(1, [unpicked]).length, 1);
});

test('INVERSE: the site online was deployed from the head of main once its CI passed, and the release from the push of its tag: the records name those commits', () => {
    const site = record('site.json');
    const release = record('release.json');
    assert.equal(site.deployed_commit, site.built_from);
    const run = release.attestations.SHA256SUMS[0];
    assert.equal(run.certificate.buildTrigger, 'push');
    const attempts = /^https:\/\/github\.com\/btcmigrationkit\/btc-migration-kit\/actions\/runs\/\d+\/attempts\/(\d+)$/.exec(run.invocation);
    assert.ok(attempts, run.invocation);
    assert.deepEqual(rerunFaults(Number(attempts[1]), release.reruns), [], 'a job of the release was run again only because no machine took it');
});
