// Audit 3, perimeter "publication": the three workflows, beyond what scripts/release-signing.test.mjs,
// scripts/audit-kit.test.mjs and scripts/audit2.test.mjs already hold (actions pinned, the token and
// the secrets given to the right steps, no pushed value written into a script).
//
//   node --test scripts/audit3-workflows.test.mjs
//
// Three of these tests are RED on b975955: each starts with its RED comment. The workflows are read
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

// RED: release.yml checks the tag out by its bare name (`ref: ${{ env.TAG }}`, that is "v0.1.3").
// actions/checkout, at the commit the workflow pins (d23441a, src/ref-helper.ts), fetches for a bare
// name both `+refs/heads/<name>*` and `+refs/tags/<name>*` (lines 119 to 124) and then checks out the
// BRANCH when one exists: `if (await git.branchExists(true, `origin/${ref}`)) { ... } else if (await
// git.tagExists(ref))` (lines 52 to 58). A branch named like the tag is therefore what the three jobs
// build, while the attestation names refs/tags/<tag> and the tag's commit: the files published and
// attested are not built from the tag, against CODE-SIGNING-POLICY.md ("Never signed: ... anything
// the workflow did not build from the tag"). It needs the right to push a branch (today the
// maintainer alone has it), so: MEDIUM.
// Fix, the smallest: `ref: refs/tags/${{ env.TAG }}` in the three checkouts of release.yml (jobs release, cli, window).
// Vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
test('BREAKING: the release workflow checks out the tag by its full name, so that a branch of the same name is never what it builds', () => {
    const refs = [];
    for (const [name, job] of Object.entries(workflow('release').jobs)) {
        for (const step of job.steps) if (/^actions\/checkout@/.test(step.uses ?? '')) refs.push(`${name}: ${step.with?.ref}`);
    }
    assert.equal(refs.length, 3, 'the three jobs that read the sources');
    assert.deepEqual(refs.filter((ref) => !/: refs\/tags\//.test(ref)), [], 'checked out by a bare name, which actions/checkout resolves to a branch first');
});

// RED: the jobs `cli` and `window` of release.yml compile every crate of the kit and of Tauri (their
// build scripts and procedural macros run: 23 and 6 crates for the command line, 95 and 36 for the
// window, scripts/audit3-data/deps.json; `cargo install tauri-cli` compiles more) with a token that
// can write the repository (`contents: write`), and they are the jobs whose later steps receive the
// signing secrets. The workflow keeps the token and the secrets out of the compiling steps'
// environment, and its header, CODE-SIGNING-POLICY.md and the notes of 0.1.2 ("no signing secret
// within reach") rest on that. GitHub does not hold a step to be a boundary: "the GITHUB_TOKEN and
// any referenced secrets can be harvested by a determined attacker" who runs commands on the runner,
// and "GitHub-hosted runners do not scan for malicious code downloaded by a user during their job,
// such as a compromised third party library"
// (https://docs.github.com/en/actions/concepts/security/compromised-runners, read on 2026-12-13).
// A build script gone bad could thus take a token that pushes to main (not protected: the site is
// deployed from it), moves a tag or replaces the files of a release, and, once the signing settings
// exist, the Developer ID certificate. HIGH (no secret is set today: the write token is the exposure).
// The harvest itself was not tried: no workflow may be run in this audit.
// Fix: build in jobs with `contents: read` and no secret (they upload their files as artifacts of the
// run); attach, sign and notarize in jobs that compile nothing. pages.yml already does this (build,
// then deploy).
// Vectors: unchanged. API: unchanged.
test('BREAKING: no job that compiles holds a token that can write, nor a job where a signing secret is read', () => {
    const found = [];
    for (const name of ['release', 'ci', 'pages']) {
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
    return step.run.replaceAll('${{ needs.release.outputs.version }}', '0.1.2');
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
            env: { PATH: `${bin}:/usr/bin:/bin`, TAG: 'v0.1.2', GITHUB_REPOSITORY: 'btcmigrationkit/btc-migration-kit', GH_TOKEN: 'none', RELEASE: release, JOURNAL: join(dir, 'journal') },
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

// RED: the release v0.1.2 carries two signatures of its sums since 2026-12-13 22:42 UTC,
// SHA256SUMS.minisig and SHA256SUMS.minisig2 (scripts/audit3-data/release.json), and the workflow of
// main knows the first only. Run again on such a release, the sums step downloads both, takes the
// first off, then stops on the second: "not of the convention: SHA256SUMS.minisig2". By then the jobs
// `cli` and `window` have replaced the eight files (`gh release upload --clobber`): the release is
// left with new files, the sums of the old ones, no first signature, and a second signature of sums
// that no longer match. docs/RELEASING.md tells never to run the workflow on a published version, and
// nothing in the workflow refuses it. LOW (a maintainer's action against the guide), MEDIUM for what
// it leaves behind: every download then fails its documented SHA-256 check.
// Fix: take SHA256SUMS.minisig2 off as SHA256SUMS.minisig is (the branch lot/signpath-readiness,
// commit 540f940, does it and is not merged), and refuse a run by hand on a release that is not a draft.
// Vectors: unchanged. API: unchanged.
test('BREAKING: run again on a release that carries both signatures, as v0.1.2 does, the sums step takes both off and writes the sums again', (t) => {
    const attached = record('release.json').assets.map((a) => a.name).filter((n) => n.startsWith('SHA256SUMS.'));
    assert.deepEqual(attached, ['SHA256SUMS.minisig', 'SHA256SUMS.minisig2'], 'what v0.1.2 carries');
    const run = runSums(attached);
    if (!run) return t.skip('no /usr/bin/shasum on this machine');
    assert.equal(run.status, 0, `the step stops: ${run.stderr.trim()}; the journal: ${run.journal.join(' | ')}`);
    assert.equal(run.sums.trimEnd().split('\n').length, 8);
});

test('DERIVED: no workflow runs on an event that gives a fork\'s code a token or a secret, the CI reads no secret and writes nothing, and the site is built by a job that can only read', () => {
    const triggers = Object.fromEntries(['release', 'ci', 'pages'].map((name) => [name, Object.keys(workflow(name).on).sort()]));
    assert.deepEqual(triggers, { release: ['push', 'workflow_dispatch'], ci: ['pull_request', 'push'], pages: ['workflow_run'] });
    for (const name of ['ci', 'pages']) assert.doesNotMatch(workflowText(name), /secrets\./, `${name}.yml reads no secret`);
    const ci = workflow('ci');
    assert.deepEqual(ci.permissions, { contents: 'read' });
    for (const [id, job] of Object.entries(ci.jobs)) assert.equal(job.permissions, undefined, `ci.yml, job ${id}: the workflow's read-only token`);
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

test('INVERSE: the site online was deployed from the head of main once its CI passed, and the release from the push of its tag: the records name those commits', () => {
    const site = record('site.json');
    const release = record('release.json');
    assert.equal(site.deployed_commit, site.built_from);
    const run = release.attestations.SHA256SUMS[0];
    assert.equal(run.certificate.buildTrigger, 'push');
    assert.match(run.invocation, /^https:\/\/github\.com\/btcmigrationkit\/btc-migration-kit\/actions\/runs\/\d+\/attempts\/1$/, 'one attempt: no job of the release was run again');
});
