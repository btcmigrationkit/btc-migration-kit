// Proofs of scripts/release-body.mjs, the text of a GitHub release written from its notes, in five
// classes (node --test scripts/release-body.test.mjs, step `repo` of scripts/ci.sh).
//
// Red on 0.1.1: the release took docs/release-notes-0.1.1.md as it is, and its relative links
// (../CHANGELOG.md, RELEASING.md, PUBLISHING.md, INTEGRATING.md, ../THREAT-MODEL.md) answered 404 on
// the release's page.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { REPOSITORY, ROOT, brokenLinks, repoFiles } from './repo-checks.mjs';
import { TAG, absoluteLink, kindAt, releaseBody } from './release-body.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const SCRIPT = join(ROOT, 'scripts', 'release-body.mjs');
const run = (...args) => spawnSync(process.execPath, [SCRIPT, ...args], { cwd: ROOT, encoding: 'utf8' });
const at = (tag) => `${REPOSITORY}/blob/${tag}/`;
/** The targets of the Markdown links of a text, outside its blocks of code. */
const targets = (text) => [...text.replace(/```[\s\S]*?```/g, '').matchAll(/\]\(([^)\s]+)(?:\s+"[^"]*")?\)/g)].map((m) => m[1]);
/** A relative link: no scheme, not a fragment of the page itself. */
const relativeOnes = (text) => targets(text).filter((t) => !/^[a-z][a-z0-9+.-]*:/i.test(t) && !t.startsWith('#'));
/** Every file of release notes the repository keeps, and the changelog the workflow falls back on. */
const NOTES = [...repoFiles().filter((f) => /^docs\/release-notes-\d+\.\d+\.\d+\.md$/.test(f)), 'CHANGELOG.md'];

test('PASSING: the notes of 0.1.1 become a text whose every relative link leads to its file at the tag, anchors kept', () => {
    const body = releaseBody(read('docs/release-notes-0.1.1.md'), 'docs/release-notes-0.1.1.md', 'v0.1.1');
    for (const path of ['CHANGELOG.md', 'THREAT-MODEL.md', 'docs/RELEASING.md', 'docs/PUBLISHING.md', 'docs/INTEGRATING.md']) {
        assert.ok(body.includes(`](${at('v0.1.1')}${path})`), path);
    }
    assert.deepEqual(relativeOnes(body), [], 'no relative link is left');
    // From another folder, with a fragment, a title, a folder and a path from the repository's root.
    const text = '[g](GUIDE.md#1-install) [t](../THREAT-MODEL.md "the model") [d](../docs/) [r](/README.md#build-and-run) [w](../wasm/README.md)';
    assert.equal(
        releaseBody(text, 'docs/release-notes-0.1.1.md', 'v0.2.0'),
        `[g](${at('v0.2.0')}docs/GUIDE.md#1-install) [t](${at('v0.2.0')}THREAT-MODEL.md "the model") [d](${REPOSITORY}/tree/v0.2.0/docs) [r](${at('v0.2.0')}README.md#build-and-run) [w](${at('v0.2.0')}wasm/README.md)`,
    );
    assert.equal(releaseBody('[c](docs/PUBLISHING.md)', 'CHANGELOG.md', 'v0.1.1'), `[c](${at('v0.1.1')}docs/PUBLISHING.md)`, 'the changelog, from the root');
    // The command the workflow runs writes the same text, and only it.
    const cli = run('docs/release-notes-0.1.1.md', 'v0.1.1');
    assert.equal(cli.status, 0, cli.stderr);
    assert.equal(cli.stdout, body);
    assert.equal(cli.stderr, '');
});

test('BREAKING: a link out of the repository or to nothing in it, and a tag that is not a version, are refused, each named, and nothing is written', () => {
    const notes = 'docs/release-notes-0.1.1.md';
    assert.throws(
        () => releaseBody('[a](NOPE.md) [b](../../etc/passwd) [c](../CHANGELOG.md) [d](RELEASING.md#a-heading)', notes, 'v0.1.1'),
        (e) => e.message === `release-body: ${notes} links to nothing in the repository: NOPE.md, ../../etc/passwd`,
    );
    assert.equal(absoluteLink('../../outside.md', notes, 'v0.1.1', () => 'file'), null, 'out of the repository, whatever is there');
    assert.equal(absoluteLink('gone.md', notes, 'v0.1.1', () => null), null);
    for (const tag of ['main', '0.1.1', 'v0.1', 'v0.1.1-rc1', 'v0.1.1; rm -rf /']) {
        assert.throws(() => releaseBody('text', notes, tag), /is not a version tag/, tag);
    }
    // The workflow's command stops with the reason, on its error output, and writes no text.
    const dead = run('docs/release-notes-0.1.1.md', 'main');
    assert.equal(dead.status, 1);
    assert.equal(dead.stdout, '');
    assert.match(dead.stderr, /main is not a version tag/);
    const missing = run('docs/release-notes-9.9.9.md', 'v9.9.9');
    assert.equal(missing.status, 1);
    assert.equal(missing.stdout, '');
    const outside = run('../outside.md', 'v0.1.1');
    assert.equal(outside.status, 1);
    assert.match(outside.stderr, /is not a file of the repository/);
    const usage = run();
    assert.equal(usage.status, 2);
    assert.match(usage.stderr, /usage: node scripts\/release-body\.mjs NOTES TAG/);
});

test('NEUTRAL: links with a scheme, fragments of the page, bare addresses, blocks of code and the prose stay byte for byte', () => {
    const notes = 'docs/release-notes-0.1.1.md';
    const kept = [
        '# btc-migration-kit 0.1.1',
        '',
        'See [the site](https://btcmigrationkit.com/download/), [a mail](mailto:a@b.c), [below](#known-limits) and https://docs.btcmigrationkit.com.',
        '[0.1.0](https://github.com/btcmigrationkit/btc-migration-kit/blob/v0.1.0/CHANGELOG.md) stays where it pointed.',
        '```',
        '[not a link](NOPE.md) cargo publish --locked -p bmk-core',
        '```',
        '`inline code`, *emphasis*, a list:',
        '* one',
        '',
    ].join('\n');
    assert.equal(releaseBody(kept, notes, 'v0.1.1'), kept);
    // In the notes of 0.1.1, only the targets of the relative links change: the rest is the same text.
    const original = read(notes);
    const body = releaseBody(original, notes, 'v0.1.1');
    const strip = (t) => t.replace(/\]\([^)\s]+\)/g, ']()');
    assert.equal(strip(body), strip(original));
    assert.equal(body.split('\n').length, original.split('\n').length);
    // No file of the repository is read for a link that is not relative.
    let asked = 0;
    releaseBody(kept, notes, 'v0.1.1', () => {
        asked += 1;
        return null;
    });
    assert.equal(asked, 0);
});

test('INVERSE: read back, each absolute link is the file its relative link named, and a body made once is left as it is', () => {
    const tag = 'v0.1.1';
    const prefix = new RegExp(`^${REPOSITORY.replace(/[./]/g, '\\$&')}/(blob|tree)/${tag}/`);
    let made = 0;
    for (const notes of NOTES) {
        const original = read(notes);
        const body = releaseBody(original, notes, tag);
        const [before, after] = [targets(original), targets(body)];
        assert.equal(after.length, before.length, notes);
        before.forEach((target, i) => {
            if (!relativeOnes(`[x](${target})`).length) return assert.equal(after[i], target, `${notes}: ${target} is kept`);
            made += 1;
            // The other way: the URL, its prefix taken away, is the path the relative link resolves to, a file of the repository.
            const [path, fragment] = after[i].replace(prefix, '').split('#');
            assert.ok(prefix.test(after[i]) && ['file', 'dir'].includes(kindAt(path)), `${notes}: ${after[i]}`);
            assert.equal(join(ROOT, path), join(ROOT, notes, '..', target.split('#')[0]), `${notes}: ${target}`);
            assert.equal(fragment, target.split('#')[1], `${notes}: the fragment of ${target}`);
        });
        assert.equal(releaseBody(body, notes, tag), body, `${notes}: a second pass changes nothing`);
    }
    assert.ok(made >= 9, `${made} links made absolute`);
});

test('DERIVED: the release workflow writes its text with the script, at the tag, before it makes the release; every notes file converts without a dead link', () => {
    const workflow = read('.github/workflows/release.yml');
    const job = workflow.slice(workflow.indexOf('  release:\n'), workflow.indexOf('\n  cli:\n'));
    const write = job.indexOf('node scripts/release-body.mjs "$NOTES" "$TAG" > "$RUNNER_TEMP/release-body.md"');
    const create = job.indexOf('gh release create "$TAG" --draft --verify-tag --title "btc-migration-kit $V" --notes-file "$RUNNER_TEMP/release-body.md"');
    assert.ok(write > 0 && create > write, 'the text is written, then the release made from it');
    assert.ok(!/--notes-file "\$NOTES"/.test(workflow), 'the notes are never sent as they are');
    // The node that runs it is the one the CI uses, pinned to a commit, set up before the step runs.
    const node = job.indexOf('uses: actions/setup-node@249970729cb0ef3589644e2896645e5dc5ba9c38 # v6\n        with:\n          node-version: 22');
    assert.ok(node > 0 && node < write, 'node 22 is set up in the release job');
    // A release that exists keeps its text: the script runs only for a release to make.
    assert.match(job, /if gh release view "\$TAG" >\/dev\/null 2>&1; then[\s\S]*else\n\s+node scripts\/release-body\.mjs/);
    // Every notes file the workflow could send converts, and the links repo-checks follows are the ones made absolute.
    assert.ok(NOTES.includes('docs/release-notes-0.1.1.md') && NOTES.includes('docs/release-notes-0.1.0.md'), NOTES.join(' '));
    for (const notes of NOTES) {
        const original = read(notes);
        assert.deepEqual(brokenLinks(notes, original), [], notes);
        assert.deepEqual(relativeOnes(releaseBody(original, notes, 'v0.1.1')), [], notes);
    }
    assert.ok(TAG.test('v0.1.1') && TAG.test('v10.20.30'));
    // The step that runs these proofs is the one scripts/ci.sh names.
    assert.match(read('scripts/ci.sh'), /node --test scripts\/repo-checks\.test\.mjs scripts\/audit-kit\.test\.mjs scripts\/release-body\.test\.mjs/);
});
