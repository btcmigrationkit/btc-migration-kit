// The CI is two workflows (14/12/2026). The site is published once every job of `ci` passed on the commit
// (pages.yml); the desktop app's jobs run in `desktop`, which the site does not wait for: the app is not what
// the site serves, and a runner GitHub cannot give its macOS job held every page back for hours.
//
//   PASSING   each step of scripts/ci.sh still runs on every push, the desktop one in its own workflow;
//   BREAKING  the desktop job put back in ci is seen: the site would wait for it again;
//   NEUTRAL   the checks keep their names, so the README's badges read the same ones;
//   INVERSE   the workflow the site does not wait for can publish nothing and writes nothing;
//   DERIVED   the badges of the desktop checks lead to the workflow that runs them.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { parseYaml } from './release-signing.mjs';
import { CI_WORKFLOWS, ROOT, ciCheckNames, ciSteps, workflowSteps } from './repo-checks.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const text = (name) => read(`.github/workflows/${name}`);
const [CI, DESKTOP] = CI_WORKFLOWS.map(text);
const PAGES = text('pages.yml');

test('PASSING: every step of the script runs on each push, the desktop app in its own workflow', () => {
    assert.deepEqual(CI_WORKFLOWS, ['ci.yml', 'desktop.yml']);
    assert.deepEqual(workflowSteps(DESKTOP), ['desktop']);
    assert.deepEqual([...workflowSteps(CI), 'desktop'].sort(), [...ciSteps()].sort());
    assert.ok('push' in parseYaml(DESKTOP).on && 'pull_request' in parseYaml(DESKTOP).on);
});

test('BREAKING: the desktop job back in ci is seen, since the site would wait for it again', () => {
    const waits = (ci) => Object.keys(parseYaml(ci).jobs).includes('desktop');
    assert.equal(waits(CI), false);
    const back = `${CI}\n  desktop:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: scripts/ci.sh desktop\n`;
    assert.equal(waits(back), true);
    assert.match(PAGES, /workflows: \[ci\]\n/, 'the site waits for ci, and for ci alone');
    assert.doesNotMatch(PAGES, /desktop/);
});

test('NEUTRAL: the checks keep the names they had', () => {
    assert.deepEqual(CI_WORKFLOWS.map(text).flatMap(ciCheckNames).sort(), ['build', 'clippy', 'deny', 'desktop (macos-15)', 'desktop (ubuntu-24.04)', 'fmt', 'repo', 'test', 'vectors', 'wasm', 'web']);
});

test('INVERSE: the workflow the site does not wait for publishes nothing and writes nothing', () => {
    const doc = parseYaml(DESKTOP);
    assert.deepEqual(doc.permissions, { contents: 'read' });
    for (const job of Object.values(doc.jobs)) assert.equal(job.permissions, undefined);
    assert.doesNotMatch(DESKTOP, /secrets\.|pages: write|id-token|deploy-pages|upload-pages-artifact/);
});

test('DERIVED: each desktop badge leads to the desktop workflow, every other to ci', () => {
    const badges = read('README.md').split('\n').filter((l) => l.includes('img.shields.io/github/check-runs/'));
    assert.equal(badges.length, 11);
    for (const line of badges) assert.match(line, line.includes('label=desktop') ? /actions\/workflows\/desktop\.yml\?/ : /actions\/workflows\/ci\.yml\?/, line);
});
