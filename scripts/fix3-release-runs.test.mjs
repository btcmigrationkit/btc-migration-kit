// Correction of the third audit, findings "the release workflow checks out the tag by its full name"
// and "run again on a release that carries both signatures" (scripts/audit3-workflows.test.mjs): every
// checkout of .github/workflows/release.yml names the tag in full, and the job release refuses a
// release already published before anything is built. Five classes for each.
//
//   node --test scripts/fix3-release-runs.test.mjs
//
// The checkout (scripts/release-signing.mjs, rule `checkout`):
//   PASSING   every checkout of release.yml names refs/tags/${{ env.TAG }} and keeps no token;
//   BREAKING  a bare name, no name at all, a branch or the event's ref is refused, its job named;
//   NEUTRAL   the tag the workflow reads is the same, and the CI and the site, which build branches, are
//             not held to a tag;
//   INVERSE   the ref checked out is the one GitHub's attestation of 0.1.2 names as the source;
//   DERIVED   the tag is checked out before the version step holds it to the kit's version, in the job
//             every other job waits for, and RELEASING.md says why the name is written in full.
// The published release (the step "Create the draft release ..." of the job release, run here by bash
// with a gh that answers as GitHub would):
//   PASSING   no release yet: a draft is made from the notes, made absolute at the tag;
//   BREAKING  a published release: the step stops, says why, makes and changes nothing; and when gh
//             cannot say whether it is a draft, it stops too;
//   NEUTRAL   a draft: its text is left as it is and the run goes on;
//   INVERSE   by a tag pushed again as by hand, the same refusal; and every job that builds waits for
//             this one, so a refusal builds nothing;
//   DERIVED   docs/RELEASING.md says a published release is refused, and the sums step still takes
//             both signatures off a draft.

import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { ROOT } from './repo-checks.mjs';
import { checkoutFindings, interpolate, parseYaml, readWorkflow } from './release-signing.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const TEXT = readWorkflow();
const DOC = parseYaml(TEXT);
const record = (name) => JSON.parse(read(`scripts/audit3-data/${name}`));
const checkouts = (doc) => Object.entries(doc.jobs).flatMap(([id, job]) => (job.steps ?? []).filter((s) => /^actions\/checkout@/.test(s.uses ?? '')).map((s) => ({ id, step: s })));
/** The workflow with `from` replaced by `to`, which must be there. */
function trap(from, to) {
    assert.ok(TEXT.includes(from), from.slice(0, 80));
    return parseYaml(TEXT.replace(from, to));
}

// ---- The checkout

test('PASSING: every checkout of release.yml names the tag in full, refs/tags/${{ env.TAG }}, and keeps no token', () => {
    assert.deepEqual(checkoutFindings(DOC), []);
    const all = checkouts(DOC);
    assert.deepEqual(all.map((c) => c.id), ['release', 'cli-build', 'window-build', 'window']);
    for (const { id, step } of all) {
        assert.equal(step.with.ref, 'refs/tags/${{ env.TAG }}', id);
        assert.equal(String(step.with['persist-credentials']), 'false', id);
    }
});

test('BREAKING: a checkout by a bare name, by no name, of a branch or of the event\'s ref is refused, its job named', () => {
    const release = '          persist-credentials: false\n          ref: refs/tags/${{ env.TAG }}\n      - uses: actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38 # v6\n        with:\n          node-version: 22\n          # No cache: nothing another run wrote is read here (BMK-SURF-04).\n          package-manager-cache: false\n      - id: version';
    const cases = {
        bare: ['${{ env.TAG }}', /^checkout: release: "actions\/checkout@[0-9a-f]{40}" checks out \$\{\{ env\.TAG \}\}, not a tag named in full/],
        branch: ['refs/heads/main', /^checkout: release: .* checks out refs\/heads\/main,/],
        event: ['${{ github.ref }}', /^checkout: release: .* checks out \$\{\{ github\.ref \}\},/],
    };
    for (const [label, [ref, expected]] of Object.entries(cases)) {
        const found = checkoutFindings(trap(release, release.replace('ref: refs/tags/${{ env.TAG }}', `ref: ${ref}`)));
        assert.equal(found.length, 1, label);
        assert.match(found[0], expected, label);
    }
    const none = checkoutFindings(trap(release, release.replace('\n          ref: refs/tags/${{ env.TAG }}', '')));
    assert.deepEqual(none.map((f) => f.replace(/"[^"]*"/, '"STEP"')), ['checkout: release: "STEP" checks out the commit of the event, not a tag named in full (refs/tags/...)']);
    const window = '        if: matrix.name == \'macos\' && env.SIGN_MACOS == \'true\'\n        uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6\n        with:\n          persist-credentials: false\n          ref: refs/tags/${{ env.TAG }}';
    assert.match(checkoutFindings(trap(window, window.replace('refs/tags/', '')))[0], /^checkout: window: "macOS, the tag's source/);
});

test('NEUTRAL: the tag the workflow reads is the same as before, and the CI and the site, which build branches, are not held to a tag', () => {
    assert.equal(DOC.env.TAG, '${{ github.event.inputs.tag || github.ref_name }}');
    for (const name of ['ci', 'desktop', 'pages']) {
        const doc = parseYaml(read(`.github/workflows/${name}.yml`));
        for (const { id, step } of checkouts(doc)) assert.ok(!String(step.with?.ref ?? '').startsWith('refs/tags/'), `${name}.yml ${id} checks out what it is run for`);
    }
});

test('INVERSE: the ref checked out for a tag is the source GitHub\'s attestation of the release names', () => {
    const attested = record('release.json').attestations.SHA256SUMS[0].certificate.sourceRepositoryRef;
    const tag = record('release.json').tag;
    for (const { id, step } of checkouts(DOC)) assert.equal(interpolate(step.with.ref, { env: { TAG: tag } }), attested, id);
});

test('DERIVED: the tag checked out is the one the version step holds to the kit\'s version, in the job every other job waits for, and RELEASING.md says why its name is written in full', () => {
    const steps = DOC.jobs.release.steps;
    const checkout = steps.findIndex((s) => /^actions\/checkout@/.test(s.uses ?? ''));
    const version = steps.findIndex((s) => s.id === 'version');
    assert.ok(checkout >= 0 && version > checkout);
    assert.match(steps[version].run, /\[\[ "\$TAG" =~ \^v\[0-9\]\+\\\.\[0-9\]\+\\\.\[0-9\]\+\$ \]\]/);
    for (const [id, job] of Object.entries(DOC.jobs)) if (id !== 'release') assert.ok([job.needs].flat().includes('release'), `${id} waits for the job release`);
    assert.ok(read('docs/RELEASING.md').replace(/\s+/g, ' ').includes('every checkout naming the tag in full (`refs/tags/...`: by a bare name, `actions/checkout` would take a branch of that name first)'));
});

// ---- The published release

/** The step that makes the draft, run by bash in the repository with a gh that answers for a release in `state` (none, draft, published, mute). */
function createStep(state, event = 'workflow_dispatch') {
    const step = DOC.jobs.release.steps.find((s) => /gh release create/.test(s.run ?? ''));
    const dir = mkdtempSync(join(tmpdir(), 'fix3-runs-'));
    try {
        const bin = join(dir, 'bin');
        mkdirSync(bin);
        writeFileSync(
            join(bin, 'gh'),
            `#!/bin/bash
echo "gh $*" >> "$JOURNAL"
case "$STATE $1 $2 $4" in
  "none release view "*) exit 1 ;;
  "draft release view --json") echo true ;;
  "published release view --json") echo false ;;
  "mute release view --json") exit 1 ;;
  *" release view "*) exit 0 ;;
  *" release create "*) exit 0 ;;
  *) echo "gh: not expected: $*" >&2; exit 64 ;;
esac
`,
        );
        chmodSync(join(bin, 'gh'), 0o755);
        const r = spawnSync('bash', ['-e', '-c', step.run], {
            cwd: ROOT,
            encoding: 'utf8',
            env: { PATH: `${bin}:${process.env.PATH}`, TAG: 'v0.1.2', STATE: state, GITHUB_EVENT_NAME: event, GH_TOKEN: 'none', RUNNER_TEMP: dir, JOURNAL: join(dir, 'journal') },
        });
        const journal = existsSync(join(dir, 'journal')) ? readFileSync(join(dir, 'journal'), 'utf8').trim().split('\n') : [];
        const body = existsSync(join(dir, 'release-body.md')) ? readFileSync(join(dir, 'release-body.md'), 'utf8') : null;
        return { status: r.status, stdout: r.stdout, stderr: r.stderr, journal, body };
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
}

test('PASSING: with no release of the tag yet, the step makes a draft from the notes, their links made absolute at the tag', () => {
    const r = createStep('none');
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.journal.length, 2);
    assert.match(r.journal[1], /^gh release create v0\.1\.2 --draft --verify-tag --title btc-migration-kit 0\.1\.2 --notes-file .*release-body\.md$/);
    assert.match(r.body, /^# btc-migration-kit 0\.1\.2/);
    assert.doesNotMatch(r.body, /\]\(\.\.\//, 'no relative link left');
});

test('BREAKING: a published release stops the step before anything is built: it says why, and makes, uploads or changes nothing; a gh that cannot say whether it is a draft stops it too', () => {
    const r = createStep('published');
    assert.equal(r.status, 1);
    assert.match(r.stderr, /the release v0\.1\.2 is published: a run never replaces its files/);
    assert.deepEqual(r.journal, ['gh release view v0.1.2', 'gh release view v0.1.2 --json isDraft --jq .isDraft']);
    assert.equal(r.body, null, 'no text written');
    const mute = createStep('mute');
    assert.notEqual(mute.status, 0);
    assert.ok(!mute.journal.some((l) => /create|upload|edit|delete/.test(l)), mute.journal.join(' | '));
});

test('NEUTRAL: a draft of the tag keeps its text, and the run goes on', () => {
    const r = createStep('draft');
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /the release v0\.1\.2 exists as a draft: its text is left as it is/);
    assert.deepEqual(r.journal, ['gh release view v0.1.2', 'gh release view v0.1.2 --json isDraft --jq .isDraft']);
    assert.equal(r.body, null);
});

test('INVERSE: by a tag pushed again as by hand, a published release is refused the same way, and every job that builds waits for this one', () => {
    for (const event of ['push', 'workflow_dispatch']) {
        const r = createStep('published', event);
        assert.equal(r.status, 1, event);
        assert.match(r.stderr, /is published/, event);
    }
    for (const id of ['cli-build', 'window-build', 'tauri-cli']) assert.equal(DOC.jobs[id].needs, 'release', id);
    assert.equal(DOC.jobs.release.steps.findIndex((s) => /gh release create/.test(s.run ?? '')), DOC.jobs.release.steps.length - 1, 'the last step of the job release');
});

test('DERIVED: docs/RELEASING.md says a published release is refused, and the sums step still takes both signatures off a draft', () => {
    const releasing = read('docs/RELEASING.md').replace(/\s+/g, ' ');
    assert.ok(releasing.includes('A release already published is refused, by hand or by a tag pushed again: its files are never replaced'));
    assert.ok(releasing.includes('The workflow never runs again on a published release (step 3)'));
    assert.ok(!releasing.includes('never run it on a version already published'), 'a rule of the guide that the workflow now holds');
    const sums = DOC.jobs.sums.steps.find((s) => /sha256sum/.test(s.run ?? '')).run;
    for (const f of ['SHA256SUMS.minisig', 'SHA256SUMS.minisig2']) assert.ok(sums.includes(`if [ -e ${f} ]; then gh release delete-asset "$TAG" ${f} --repo "$GITHUB_REPOSITORY" --yes; fi`), f);
});
