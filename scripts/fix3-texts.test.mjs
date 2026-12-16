// Corrections of the third audit in the texts (scripts/audit3-claims.test.mjs): the download page no
// longer calls its version the first with files to download, SECURITY.md no longer counts every release
// file that a rebuild does not give to the byte as a vulnerability, and the protection docs/RELEASING.md
// gives main and the release tags stops neither the maintainer's own pushes nor his tags. Five
// classes for each.
//
//   node --test scripts/fix3-texts.test.mjs
//
// The download page (web/i18n/*.json, download; web/download.mjs):
//   PASSING   no English text of the page calls its version the first with files to download, the
//             version still named; the comment of web/download.mjs no longer says it either;
//   BREAKING  the sixteen sections as they were at b975955 are each refused by the same check;
//   NEUTRAL   every language has the keys of the English page, no more and no fewer;
//   INVERSE   the sentence each language had is in none of its texts now;
//   DERIVED   no text of the repository says it any more.
// SECURITY.md:
//   PASSING   the WebAssembly module rebuilt to other bytes is still a vulnerability to report;
//   BREAKING  the sentence of b975955, and a release file said the same way, are refused;
//   NEUTRAL   every other line of what counts as a vulnerability is as it was;
//   INVERSE   the documents that say the builds are not proven reproducible still say it, and the
//             record says why: bmk rebuilt from the tag is not the bmk released;
//   DERIVED   the module's rebuild that SECURITY.md keeps is the one the CI runs and the record holds.
// The rulesets of docs/RELEASING.md:
//   PASSING   main refuses a deletion and a force push, the tags v* a deletion, a force push and a
//             move; both active, no one to bypass them;
//   BREAKING  a rule that would stop the maintainer is refused: a review or checks asked for, main
//             updated by no one, tags created by no one, a linear history, signed commits;
//   NEUTRAL   the table says what the commands set, no review is asked, and SignPath's pipeline
//             policy is met by both;
//   INVERSE   what GitHub holds, as recorded, is what the guide says: none of it yet, or its two
//             rulesets once they are set;
//   DERIVED   the history of main is why: its merges and its unsigned commits are pushed by the
//             maintainer alone.

import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { ROOT, brokenLinks } from './repo-checks.mjs';

const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const git = (...args) => execFileSync('git', ['-C', ROOT, ...args], { encoding: 'utf8' });
const prose = (text) => text.replace(/\s+/g, ' ');
const record = (name) => JSON.parse(read(`scripts/audit3-data/${name}`));
const LANGUAGES = readdirSync(join(ROOT, 'web', 'i18n')).filter((f) => f.endsWith('.json')).map((f) => f.replace('.json', '')).sort();
const AUDITED = 'b975955';

// ---- The download page

/** What is stale in a language's download section, against the English one of now: a key English no longer has, the English claim. */
function staleDownload(section, english, version) {
    const out = Object.keys(section).filter((k) => !(k in english)).map((k) => `download.${k} is no longer a text of the page`);
    for (const [k, v] of Object.entries(section)) if (/is the first with files to download/.test(String(v).replaceAll('{version}', version))) out.push(`download.${k} calls the version the first with files to download`);
    return out;
}
const current = (lang) => JSON.parse(read(`web/i18n/${lang}.json`));
const audited = (lang) => JSON.parse(git('show', `${AUDITED}:web/i18n/${lang}.json`));

test('PASSING: no English text of the download page calls its version the first with files to download, the version still named, and web/download.mjs no longer says it', async () => {
    const { RELEASE } = await import('../web/download.mjs');
    const en = current('en').download;
    assert.deepEqual(staleDownload(en, en, RELEASE.version), []);
    assert.equal(en.tag_version, 'Version {version}');
    assert.doesNotMatch(read('web/download.mjs'), /first with files to download/);
});

test('BREAKING: the sixteen download sections as they were at the audit are each refused by the same check', () => {
    assert.equal(LANGUAGES.length, 16);
    const en = current('en').download;
    for (const lang of LANGUAGES) {
        const found = staleDownload(audited(lang).download, en, '0.1.2');
        assert.ok(found.includes('download.status is no longer a text of the page'), `${lang}: ${found.join('; ')}`);
        if (lang === 'en') assert.ok(found.includes('download.status calls the version the first with files to download'));
    }
});

test('NEUTRAL: every language has the keys of the English download page, no more and no fewer', () => {
    const keys = Object.keys(current('en').download).sort();
    for (const lang of LANGUAGES) assert.deepEqual(Object.keys(current(lang).download).sort(), keys, lang);
});

test('INVERSE: the sentence each language had at the audit is in none of its texts now', () => {
    for (const lang of LANGUAGES) {
        const old = audited(lang).download.status;
        const first = old.split(/(?<=[.。।۔])\s*/)[0];
        assert.ok(first.length > 15 && first.length < old.length, `${lang}: ${first}`);
        const now = JSON.stringify(current(lang));
        assert.ok(!now.includes(first) && !now.includes(old), `${lang}: ${first}`);
    }
});

test('DERIVED: no text of the repository calls a version the first with files to download', () => {
    // git grep answers 1 when it finds nothing.
    const r = spawnSync('git', ['-C', ROOT, 'grep', '-l', '-i', 'first with files to download', '--', '.', ':!scripts/audit3-claims.test.mjs', ':!scripts/fix3-texts.test.mjs'], { encoding: 'utf8' });
    assert.deepEqual([r.status, r.stdout.trim()], [1, '']);
});

// ---- SECURITY.md

/** What SECURITY.md would count as a vulnerability that no file of a release can avoid while the builds are not reproducible. */
const everyRelease = (text) => /(release artifact|release file|file of a release|release's files?) that cannot be rebuilt to the same bytes/i.test(prose(text));
const bullets = (text) => prose(text.slice(text.indexOf('In particular:'), text.indexOf('## What does not'))).split(' * ').slice(1);

test('PASSING: SECURITY.md still counts the WebAssembly module rebuilt from its tag to other bytes as a vulnerability to report', () => {
    const security = read('SECURITY.md');
    assert.ok(!everyRelease(security));
    assert.ok(bullets(security).some((b) => b.startsWith('the WebAssembly module, rebuilt from its tag (`node wasm/build.mjs --check`), not giving the bytes that are published.')));
});

test('BREAKING: the sentence of the audited SECURITY.md, and a release file said the same way, are refused', () => {
    assert.ok(everyRelease(git('show', `${AUDITED}:SECURITY.md`)));
    for (const s of ['* a release artifact that cannot be rebuilt to the same bytes.', '* any file of a release that cannot be rebuilt to the same bytes.', '* a release file that cannot be\n  rebuilt to the same bytes.']) assert.ok(everyRelease(s), s);
});

/**
 * The bullets the external audit of 2026-12-16 added to what counts (BMK-SURF-12): the window, the local
 * API, the custodian mode and the address-check page, which the policy audited here did not name. Each is
 * given by its opening words; they are expected in addition to the audited bullets (BMK-SURF-15).
 */
const SURF_12_BULLETS = [
    'the window (the app BTC Migration Kit) letting its page call a command of a plugin',
    '`bmk-api` answering a request that does not carry its credential',
    'the custodian mode (`bmk-custody`, `bmk-api`, the window) letting through a plan its policy refuses',
    'the address-check page of btcmigrationkit.com running a script from what it is given',
];

/** Whether a bullet of what counts is one of SURF_12_BULLETS. */
const isSurf12Bullet = (bullet) => SURF_12_BULLETS.some((opening) => bullet.startsWith(opening));

/**
 * What counts in `security`, held against the audited policy: the SURF_12_BULLETS it holds (by their
 * index in that list), and the other bullets that differ from the audited ones at the same place.
 */
function whatCountsAgainstAudit(security) {
    const auditedBullets = bullets(git('show', `${AUDITED}:SECURITY.md`));
    const allBullets = bullets(security);
    const addedByAudit = allBullets.filter(isSurf12Bullet);
    const others = allBullets.filter((bullet) => !isSurf12Bullet(bullet));
    const changed = others.filter((bullet, index) => bullet !== auditedBullets[index]);
    return {
        surf12Indexes: addedByAudit.map((bullet) => SURF_12_BULLETS.findIndex((opening) => bullet.startsWith(opening))),
        otherCount: others.length,
        auditedCount: auditedBullets.length,
        changed,
    };
}

test('NEUTRAL: every other line of what counts as a vulnerability is as it was at the audit, the four bullets of BMK-SURF-12 added', () => {
    const { surf12Indexes, otherCount, auditedCount, changed } = whatCountsAgainstAudit(read('SECURITY.md'));
    assert.deepEqual(surf12Indexes, [0, 1, 2, 3], 'exactly the four bullets of BMK-SURF-12, once each');
    assert.equal(otherCount, auditedCount);
    assert.equal(changed.length, 1);
    assert.match(changed[0], /^the WebAssembly module/);
    assert.equal(read('SECURITY.md').split('## What does not')[1], git('show', `${AUDITED}:SECURITY.md`).split('## What does not')[1], 'the rest of the file');
});

test('BREAKING: a bullet added to what counts that BMK-SURF-12 does not name, or one of its bullets dropped, is found (BMK-SURF-15)', () => {
    const security = read('SECURITY.md');
    const reportOpening = '* a report or a PDF whose digest check';
    const withUnnamedBullet = security.replace(reportOpening, `* a bullet no audit added;\n${reportOpening}`);
    const unnamed = whatCountsAgainstAudit(withUnnamedBullet);
    assert.equal(unnamed.otherCount, unnamed.auditedCount + 1);
    const pageOpening = '* the address-check page of btcmigrationkit.com';
    const pageBullet = security.slice(security.indexOf(pageOpening), security.indexOf(reportOpening));
    assert.deepEqual(whatCountsAgainstAudit(security.replace(pageBullet, '')).surf12Indexes, [0, 1, 2]);
});

test('INVERSE: the documents that say the builds are not proven reproducible still say it, SECURITY.md points to one of them, and the record says why', () => {
    assert.match(prose(read('docs/RELEASING.md')), /Two builds of the same commit are not yet proven to give the same bytes/);
    assert.match(prose(read('CODE-SIGNING-POLICY.md')), /the builds are not proven reproducible yet/);
    assert.match(prose(read('SECURITY.md')), /The other files of a release are not proven reproducible yet \(\[docs\/RELEASING\.md\]\(docs\/RELEASING\.md\)\)/);
    assert.deepEqual(brokenLinks('SECURITY.md', read('SECURITY.md')), []);
    const rebuild = record('rebuild.json');
    assert.equal(rebuild.same_bytes, false);
    assert.notEqual(rebuild.rebuilt.sha256, rebuild.released_sha256);
});

test('DERIVED: the module\'s rebuild that SECURITY.md keeps is the one the CI runs, and the record of 0.1.2 found it to the byte', () => {
    assert.match(read('scripts/ci.sh'), /step_wasm\(\) \{ node wasm\/build\.mjs --check && /);
    const wasm = record('wasm-rebuild.json');
    assert.equal(wasm.command, 'node wasm/build.mjs --check');
    assert.equal(wasm.status, 0);
    assert.match(wasm.last_line, /every artifact matches the manifest byte for byte/);
});

// ---- The rulesets of docs/RELEASING.md

/** The rulesets RELEASING.md creates with the GitHub CLI, as GitHub receives them. */
const RELEASING = read('docs/RELEASING.md');
const rulesets = (text = RELEASING) => [...text.matchAll(/gh api --method POST repos\/btcmigrationkit\/btc-migration-kit\/rulesets --input - <<'JSON'\n([\s\S]*?)\nJSON\n/g)].map((m) => JSON.parse(m[1]));
/** What in a ruleset would stop the maintainer, who pushes his own merges to main and creates the tags, alone, with no review and unsigned commits. */
function blocksMaintainer(ruleset) {
    const out = [];
    const types = ruleset.rules.map((r) => r.type);
    for (const t of ['pull_request', 'required_status_checks', 'required_linear_history', 'required_signatures', 'required_deployments', 'merge_queue']) if (types.includes(t)) out.push(`${ruleset.name}: ${t}`);
    if (ruleset.target === 'branch' && types.includes('update')) out.push(`${ruleset.name}: update, which no one may then do`);
    if (types.includes('creation')) out.push(`${ruleset.name}: creation, which no one may then do`);
    return out;
}

test('PASSING: RELEASING.md protects main from a deletion and a force push, and the tags v* from a deletion, a force push and a move, both active, no one to bypass them', () => {
    const [main, tags] = rulesets();
    assert.deepEqual(main, { name: 'main', target: 'branch', enforcement: 'active', bypass_actors: [], conditions: { ref_name: { include: ['~DEFAULT_BRANCH'], exclude: [] } }, rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }] });
    assert.deepEqual(tags, { name: 'release tags', target: 'tag', enforcement: 'active', bypass_actors: [], conditions: { ref_name: { include: ['refs/tags/v*'], exclude: [] } }, rules: [{ type: 'deletion' }, { type: 'non_fast_forward' }, { type: 'update' }] });
    for (const r of [main, tags]) assert.deepEqual(blocksMaintainer(r), [], r.name);
});

test('BREAKING: a rule that would stop the maintainer is refused: a review or checks asked for, main updated by no one, tags created by no one, a linear history, signed commits', () => {
    const [main, tags] = rulesets();
    const plus = (r, rule) => ({ ...r, rules: [...r.rules, rule] });
    assert.deepEqual(blocksMaintainer(plus(main, { type: 'pull_request', parameters: { required_approving_review_count: 1 } })), ['main: pull_request']);
    assert.deepEqual(blocksMaintainer(plus(main, { type: 'required_status_checks' })), ['main: required_status_checks']);
    assert.deepEqual(blocksMaintainer(plus(main, { type: 'update' })), ['main: update, which no one may then do']);
    assert.deepEqual(blocksMaintainer(plus(main, { type: 'required_linear_history' })), ['main: required_linear_history']);
    assert.deepEqual(blocksMaintainer(plus(tags, { type: 'creation' })), ['release tags: creation, which no one may then do']);
    assert.deepEqual(blocksMaintainer(plus(tags, { type: 'required_signatures' })), ['release tags: required_signatures']);
    // And the guide's own text, with such a rule written into it, is caught the same way.
    const asked = RELEASING.replace('"rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]}', '"rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "pull_request"}]}');
    assert.notEqual(asked, RELEASING);
    assert.deepEqual(rulesets(asked).flatMap(blocksMaintainer), ['main: pull_request']);
});

test('NEUTRAL: the table of RELEASING.md says what the commands set, no review is asked, and SignPath\'s pipeline policy is met by both rulesets', () => {
    const words = { deletion: 'Restrict deletions', non_fast_forward: 'Block force pushes', update: 'Restrict updates' };
    const table = [...RELEASING.matchAll(/^\| `(main|release tags)` \| [^|]+ \| ([^|]+) \|$/gm)].map((m) => [m[1], m[2].trim()]);
    assert.deepEqual(table, rulesets().map((r) => [r.name, r.rules.map((x) => words[x.type]).join('; ')]));
    assert.match(prose(RELEASING), /No rule asks for a pull request or a review: the project has one maintainer, who pushes his own commits to `main`/);
    const policy = read('.signpath/policies/btc-migration-kit/release-signing.yml');
    assert.match(policy, /allow_bypass_actors: false\n {6}rules:\n {8}- type: non_fast_forward\n {8}- type: deletion\n/);
    for (const r of rulesets()) {
        assert.deepEqual(r.bypass_actors, [], r.name);
        for (const t of ['non_fast_forward', 'deletion']) assert.ok(r.rules.some((x) => x.type === t), `${r.name}: ${t}`);
    }
});

test('INVERSE: what GitHub holds, as recorded, is what the guide says: none of it yet, as its readiness table says too, or once set, its two rulesets and no other', () => {
    const github = record('github.json');
    const unset = /nothing of it is set yet: the repository has no ruleset and no branch protection/.test(prose(RELEASING));
    if (github.rulesets.length === 0) {
        assert.ok(unset, 'the guide says nothing is set');
        assert.equal(github.branches.find((b) => b.name === 'main').protected, false);
        assert.match(RELEASING, /^\| Main and tags protected \|[^\n]*\| To set on GitHub \|$/m);
    } else {
        // Recorded again once the administrator has set them (node scripts/audit3-record.mjs github).
        assert.ok(!unset, 'the guide no longer says nothing is set');
        const held = github.rulesets.map((r) => [r.name, r.target, r.enforcement]).sort();
        assert.deepEqual(held, rulesets().map((r) => [r.name, r.target, r.enforcement]).sort());
    }
});

test('DERIVED: the history of main is why no such rule is set: the maintainer pushes merges and unsigned commits to it, alone', () => {
    assert.ok(git('log', '--merges', '-n', '1', '--format=%h', '91a68d0').trim() !== '', 'merges on main, which a linear history would refuse');
    assert.deepEqual([...new Set(git('log', '-n', '100', '--format=%G?', '91a68d0').trim().split('\n'))], ['N'], 'unsigned commits, which required signatures would refuse');
    assert.deepEqual(record('github.json').collaborators, [{ login: 'mounirrquiba', role_name: 'admin' }], 'one account writes: a required review would have no one to give it');
});
