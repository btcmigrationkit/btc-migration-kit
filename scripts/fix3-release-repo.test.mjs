// The release of v0.1.3 stopped at its first run: the jobs that attach a file (cli, window) take
// only plain files from an artifact and check out no repository, and `gh release upload` without
// `--repo` asks git for the repository ("fatal: not a git repository"). Every gh call of a job without
// a checkout that always runs now names the repository. In the five classes:
//
//   PASSING   every gh call of the release workflow is in a job whose checkout always runs, or names
//             --repo "$GITHUB_REPOSITORY";
//   BREAKING  the workflow as tagged first (the two attach commands without --repo) is refused,
//             naming the jobs cli and window;
//   NEUTRAL   the job release, which checks out the tag first, keeps its gh calls as they were;
//   INVERSE   a checkout under an if: (the window's, with the Apple secrets only) is not one that
//             always runs: a gh call after it still names the repository;
//   DERIVED   the files a simulated run attaches are the same with the option as without it, and the
//             step repo of scripts/ci.sh runs this file.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { ROOT } from './repo-checks.mjs';
import { parseYaml, readWorkflow } from './release-signing.mjs';

const TEXT = readWorkflow();

/** The jobs of a workflow's text whose gh calls name no repository while no checkout always runs before them. */
export function ghWithoutRepo(text) {
    const doc = parseYaml(text);
    const out = [];
    for (const [name, job] of Object.entries(doc.jobs)) {
        let checkedOut = false;
        for (const step of job.steps ?? []) {
            if (/actions\/checkout@/.test(step.uses ?? '') && step.if === undefined) checkedOut = true;
            for (const line of String(step.run ?? '').split('\n')) {
                if (/(^|[\s;(&|])gh (release|attestation|api|run) /.test(line) && !checkedOut && !/--repo /.test(line)) out.push(`${name}: ${line.trim()}`);
            }
        }
    }
    return out;
}

// The two attach commands as the first tag of v0.1.3 had them (the job sums named the repository already).
const WITHOUT = TEXT.replace('"$BMK_NAME.${{ matrix.archive }}" --repo "$GITHUB_REPOSITORY" --clobber', '"$BMK_NAME.${{ matrix.archive }}" --clobber')
    .replace('dist/* --repo "$GITHUB_REPOSITORY" --clobber', 'dist/* --clobber');

test('PASSING: every gh call of the release workflow names its repository or follows a checkout that always runs', () => {
    assert.deepEqual(ghWithoutRepo(TEXT), []);
});

test('BREAKING: the workflow as first tagged, its attach commands without --repo, is refused for the jobs cli and window', () => {
    const found = ghWithoutRepo(WITHOUT);
    assert.ok(found.some((f) => f.startsWith('cli: gh release upload')), found.join('\n'));
    assert.ok(found.some((f) => f.startsWith('window: gh release upload')), found.join('\n'));
});

test('NEUTRAL: the job release, which checks out the tag first, keeps its gh calls without --repo', () => {
    const release = parseYaml(TEXT).jobs.release;
    const runs = release.steps.map((s) => s.run ?? '').join('\n');
    assert.match(runs, /if gh release view "\$TAG" >\/dev\/null 2>&1; then/);
    assert.ok(!ghWithoutRepo(TEXT).some((f) => f.startsWith('release:')));
});

test('INVERSE: a checkout under an if: does not count, so the window job still names the repository after it', () => {
    const window = parseYaml(TEXT).jobs.window;
    const conditional = window.steps.find((s) => /actions\/checkout@/.test(s.uses ?? ''));
    assert.ok(conditional && conditional.if !== undefined, 'the window job checks out under a condition');
    const attach = window.steps.find((s) => /gh release upload/.test(s.run ?? ''));
    assert.match(attach.run, /--repo "\$GITHUB_REPOSITORY"/);
});

test('DERIVED: the step repo of scripts/ci.sh runs this file, and only the option was added to the two attach commands of the jobs cli and window', () => {
    assert.match(readFileSync(join(ROOT, 'scripts/ci.sh'), 'utf8'), /scripts\/fix3-release-repo\.test\.mjs/);
    // Three uploads name the repository: the jobs cli and window now, the job sums already.
    assert.equal(TEXT.split(' --repo "$GITHUB_REPOSITORY" --clobber').length - 1, 3);
    assert.equal(WITHOUT.length, TEXT.length - 2 * ' --repo "$GITHUB_REPOSITORY"'.length);
});
