// Proofs of scripts/publish-docs.mjs in five classes (node --test): the tree of the documentation site
// written from docs/, as GitBook's site Git Sync reads it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
    REPOSITORY, ROOT, SITE_TITLE, SPACES, filesUnder, frontMatterProblems, linksOf, markdownUnder, pagesOf, plainSafe, publish, readYaml,
    siteOf, siteProblems, summaryEntries, titleOf, treeProblems, yamlOf, yamlText,
} from './publish-docs.mjs';

const work = mkdtempSync(join(tmpdir(), 'bmk-publish-docs-'));
process.on('exit', () => rmSync(work, { recursive: true, force: true }));
let n = 0;
const fresh = () => join(work, `out-${(n += 1)}`);
/** Every file of a tree with its SHA-256, .git aside. */
const digest = (dir) => filesUnder(dir).map((f) => `${f} ${createHash('sha256').update(readFileSync(join(dir, f))).digest('hex')}`);
const OUT = fresh();
const RESULT = publish({ out: OUT });

/** A repository of a few files, for the cases the real docs/ must never show. */
function fakeRepo(pages, extra = {}) {
    const root = join(work, `repo-${(n += 1)}`);
    for (const [path, text] of Object.entries({ 'THREAT-MODEL.md': '# Threat model\n', ...extra, ...Object.fromEntries(Object.entries(pages).map(([p, t]) => [`docs/${p}`, t])) })) {
        mkdirSync(join(root, path, '..'), { recursive: true });
        writeFileSync(join(root, path), text);
    }
    return root;
}
const space = (key, path, toc, dflt = false) => ({ key, title: key, path, ...(dflt ? { default: true } : {}), toc });
const fail = (fn) => {
    try {
        fn();
    } catch (e) {
        return e.message;
    }
    return null;
};

test('PASSING: the tree is written: gitbook-docs.yaml, then the three spaces, each with its README, its table of contents, its pages and its pictures', () => {
    assert.deepEqual(treeProblems(OUT), []);
    assert.equal(RESULT.spaces, 3);
    const files = filesUnder(OUT);
    assert.ok(files.includes('gitbook-docs.yaml'));
    // At the root, besides the site's configuration, only the README that says where to change the pages.
    assert.deepEqual(files.filter((f) => !f.includes('/')), ['README.md', 'gitbook-docs.yaml']);
    assert.match(readFileSync(join(OUT, 'README.md'), 'utf8'), /scripts\/publish-docs\.mjs/);
    for (const s of SPACES) {
        assert.ok(files.includes(`${s.path}/README.md`) && files.includes(`${s.path}/SUMMARY.md`), s.path);
        for (const p of pagesOf(s)) assert.ok(files.includes(`${s.path}/${p.out}`), `${s.path}/${p.out}`);
    }
    assert.equal(RESULT.pages, SPACES.reduce((k, s) => k + pagesOf(s).length, 0));
    assert.equal(RESULT.pictures, files.filter((f) => /\/images\//.test(f)).length);
    // The command line prints what it wrote.
    const run = spawnSync(process.execPath, [join(ROOT, 'scripts', 'publish-docs.mjs'), '--out', fresh()], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    assert.match(run.stdout, /^publish-docs: 3 spaces, \d+ pages, \d+ pictures written to /);
});

test('PASSING: gitbook-docs.yaml follows the rules of its schema: unique keys, one default space, each directory a space of the tree', () => {
    const site = readYaml(readFileSync(join(OUT, 'gitbook-docs.yaml'), 'utf8'));
    assert.deepEqual(site, siteOf());
    assert.equal(site.$schema, 'https://api.gitbook.com/gitbook-docs.yaml');
    assert.equal(site.site.title, SITE_TITLE);
    assert.deepEqual(site.site.structure.map((s) => [s.key, s.title, s.path, s.default === true, s.content.directory]), [
        ['space-guide', 'Guide', 'guide', true, './guide'],
        ['space-cli', 'Command line', 'command-line', false, './command-line'],
        ['space-developers', 'Developers', 'developers', false, './developers'],
    ]);
    assert.deepEqual(siteProblems(site, OUT), []);
});

test('BREAKING: a key given twice, two defaults or none, a missing or climbing directory, an unknown property: each named by the schema\'s rules', () => {
    const base = () => JSON.parse(JSON.stringify(siteOf()));
    const twice = base();
    twice.site.structure[1].key = 'space-guide';
    assert.ok(siteProblems(twice, OUT).includes('space-guide: the key is given twice'));
    const two = base();
    two.site.structure[2].default = true;
    assert.ok(siteProblems(two, OUT).includes('the site marks 2 default spaces, not one'));
    const none = base();
    delete none.site.structure[0].default;
    assert.ok(siteProblems(none, OUT).includes('the site marks 0 default spaces, not one'));
    const missing = base();
    missing.site.structure[1].content.directory = './nowhere';
    assert.ok(siteProblems(missing, OUT).includes('space-cli: content.directory ./nowhere is not a folder of the tree'));
    const climbing = base();
    climbing.site.structure[1].content.directory = '../elsewhere';
    assert.ok(siteProblems(climbing, OUT).includes('space-cli: content.directory ../elsewhere climbs out of the site\'s folder'));
    const unknown = base();
    unknown.site.structure[0].colour = 'red';
    unknown.site.logo = 'x.png';
    assert.ok(siteProblems(unknown, OUT).includes('space-guide: a property colour the schema does not know'));
    assert.ok(siteProblems(unknown, OUT).includes('the site has a property logo the schema does not know'));
    // A YAML text outside the subset this script writes and reads: refused, not guessed.
    assert.match(fail(() => readYaml('site:\n  title: BTC\n  title: Kit\n')), /the key title is given twice/);
    assert.match(fail(() => readYaml('site:\n  title: Step 1: start\n')), /a value YAML would read otherwise/);
    assert.match(fail(() => readYaml('site:\n   title: odd indentation\n')), /an indentation this file does not use/);
    assert.match(fail(() => readYaml('site:\n  title: "unclosed\n')), /a quoted text YAML would not read/);
});

test('BREAKING: a page in no space, a link to nothing, a #fragment, a link out of the repository, a bad front matter: nothing is written', () => {
    const toc = (...pages) => [space('g', 'guide', [{ out: 'README.md', from: 'README.md' }, ...pages], true)];
    const cases = [
        [{ 'README.md': '# Home\n', 'lost.md': '# Lost\n' }, toc(), /pages of docs\/ in no space: lost\.md/],
        [{ 'README.md': '# Home\n\n[x](nothing.md)\n' }, toc(), /nothing\.md leads to nothing in the repository/],
        [{ 'README.md': '# Home\n\n[x](a.md#a-heading)\n', 'a.md': '# A\n' }, toc({ out: 'a.md', from: 'a.md' }), /a #fragment/],
        [{ 'README.md': '# Home\n\n[x](../../../etc/passwd)\n' }, toc(), /leads to nothing in the repository/],
        [{ 'README.md': '---\ndescription: Step 1: the wallet\n---\n# Home\n' }, toc(), /put it in double quotes/],
        [{ 'README.md': 'No title.\n' }, toc(), /does not open with its title/],
        [{ 'README.md': `# Home\n\n[x](${REPOSITORY}/blob/main/NOPE.md)\n` }, toc(), /NOPE\.md names nothing in the repository/],
        [{ 'README.md': '# Home\n\n<img src="images/a.png">\n' }, toc(), /an HTML link or picture/],
        [{ 'README.md': '# Home\n' }, [space('g', 'guide', [{ out: 'README.md', from: 'README.md' }, { out: 'x.md', from: 'x.md' }], true)], /docs\/x\.md does not exist/],
    ];
    for (const [pages, spaces, why] of cases) {
        const root = fakeRepo(pages);
        const out = fresh();
        assert.match(fail(() => publish({ root, out, spaces })) ?? 'written', why, JSON.stringify(pages));
        assert.ok(!existsSync(out), 'nothing written');
    }
    // A folder that holds other files is not replaced; one inside the repository is refused.
    const foreign = fresh();
    mkdirSync(foreign);
    writeFileSync(join(foreign, 'notes.txt'), 'mine\n');
    assert.match(fail(() => publish({ out: foreign })), /not a tree of this script, and nothing was touched/);
    assert.equal(readFileSync(join(foreign, 'notes.txt'), 'utf8'), 'mine\n');
    assert.match(fail(() => publish({ out: join(ROOT, 'site-out') })), /inside the repository/);
    assert.ok(!existsSync(join(ROOT, 'site-out')));
    const run = spawnSync(process.execPath, [join(ROOT, 'scripts', 'publish-docs.mjs')], { encoding: 'utf8' });
    assert.equal(run.status, 2);
});

test('BREAKING: front matters GitBook would stop at are refused, each for its fault', () => {
    for (const [header, fault] of [
        ['---\ndescription: Step 1: the wallet\n---\n', 'put it in double quotes'],
        ['---\ndescription: a page\n\n# Title\n', 'not closed'],
        ['---\n  description: a page\n---\n', 'not a key a page may carry'],
        ['---\nlayout: wide\n---\n', 'not a key a page may carry'],
        ['---\nicon: book\nicon: map\n---\n', 'given twice'],
        ['---\ndescription: "a "quoted" word"\n---\n', 'double quotes'],
        ['---\ndescription: yes\n---\n', 'double quotes'],
        ['---\ndescription: 2026-12-13\n---\n', 'double quotes'],
        ['--- \ndescription: a page\n---\n', 'does not open'],
        ['---\ndescription\n---\n', 'is not `key: value`'],
    ]) {
        const found = frontMatterProblems('p.md', header);
        assert.ok(found.length === 1 && found[0].includes(fault), `${JSON.stringify(header)}: ${JSON.stringify(found)}`);
    }
});

test('NEUTRAL: two runs give the same tree, byte for byte; .git is kept; docs/ is not touched; code is not rewritten', () => {
    const before = digest(join(ROOT, 'docs'));
    const again = fresh();
    publish({ out: again });
    assert.deepEqual(digest(again), digest(OUT));
    // Written again over itself, with a .git of its own: the same tree, the .git as it was.
    mkdirSync(join(again, '.git'));
    writeFileSync(join(again, '.git', 'HEAD'), 'ref: refs/heads/main\n');
    writeFileSync(join(again, 'guide', 'left-over.md'), '# Left over\n');
    publish({ out: again });
    assert.deepEqual(digest(again), digest(OUT));
    assert.equal(readFileSync(join(again, '.git', 'HEAD'), 'utf8'), 'ref: refs/heads/main\n');
    assert.deepEqual(digest(join(ROOT, 'docs')), before);
    // A link in a block of code or in inline code is text, and stays as it is.
    const root = fakeRepo({ 'README.md': '# Home\n\n```\n[a](../outside.md)\n```\n\nSee `[b](../nowhere.md)` and [c](a.md).\n', 'a.md': '# A\n' });
    const out = fresh();
    publish({ root, out, spaces: [space('g', 'guide', [{ out: 'README.md', from: 'README.md' }, { out: 'a.md', from: 'a.md' }], true)] });
    assert.equal(readFileSync(join(out, 'guide', 'README.md'), 'utf8'), '# Home\n\n```\n[a](../outside.md)\n```\n\nSee `[b](../nowhere.md)` and [c](a.md).\n');
    // A valid front matter is kept as it is; a plain title is written plain.
    assert.deepEqual(frontMatterProblems('p.md', '---\ndescription: "Check a wallet: every output."\nicon: wallet\n---\n# P\n'), []);
    assert.deepEqual(frontMatterProblems('p.md', '---\n---\n# Empty front matter\n'), []);
    assert.equal(titleOf('---\nicon: book\n---\n# The title\n'), 'The title');
    assert.ok(plainSafe('BTC Migration Kit') && plainSafe('./guide') && plainSafe('https://api.gitbook.com/gitbook-docs.yaml'));
});

test('INVERSE: every page of docs/ is in one space, and every page of each space in its table of contents and back', () => {
    const placed = SPACES.flatMap((s) => pagesOf(s).map((p) => p.from)).sort();
    assert.deepEqual(placed, markdownUnder(join(ROOT, 'docs')));
    assert.equal(new Set(placed).size, placed.length, 'a page in two places');
    for (const s of SPACES) {
        const pages = filesUnder(join(OUT, s.path)).filter((f) => f.endsWith('.md') && f !== 'SUMMARY.md');
        const listed = summaryEntries(readFileSync(join(OUT, s.path, 'SUMMARY.md'), 'utf8')).map((e) => e.target).filter((t) => !t.includes('://'));
        assert.deepEqual([...listed].sort(), pages, s.path);
        assert.equal(listed[0], 'README.md');
    }
    // Inside a space a link stays relative; to another space or out of docs/, it leads to GitHub.
    const guide = linksOf(readFileSync(join(OUT, 'guide', 'README.md'), 'utf8')).map((l) => l.target);
    assert.ok(guide.includes('install.md') && guide.includes('levels.md'));
    assert.ok(guide.includes(`${REPOSITORY}/blob/main/docs/command-line/README.md`));
    const reference = linksOf(readFileSync(join(OUT, 'command-line', 'reference', 'bmk.md'), 'utf8')).map((l) => l.target);
    assert.ok(reference.includes('../migrating-your-outputs.md'));
    assert.ok(reference.includes(`${REPOSITORY}/blob/main/schema/exposure-report-1.schema.json`));
});

test('DERIVED: no link of the tree is broken, every picture is shown with its text and caption, and the tables of contents carry the pages\' titles', () => {
    // treeProblems reads the tree back from the disk: links, pictures, titles, front matters.
    assert.deepEqual(treeProblems(OUT), []);
    let absolute = 0;
    for (const f of filesUnder(OUT).filter((x) => x.endsWith('.md'))) {
        for (const l of linksOf(readFileSync(join(OUT, f), 'utf8'))) {
            const m = /^https:\/\/github\.com\/btcmigrationkit\/btc-migration-kit\/(blob|tree)\/main\/([^#]+)$/.exec(l.target);
            if (m) {
                absolute += 1;
                assert.ok(existsSync(join(ROOT, m[2])), `${f}: ${l.target}`);
            }
        }
    }
    assert.ok(absolute >= 10, `${absolute} links to the repository`);
    // A tree changed by hand is caught: a page left out, a broken link, a picture shown by no page.
    const hurt = fresh();
    publish({ out: hurt });
    writeFileSync(join(hurt, 'guide', 'orphan.md'), '# Orphan\n\n[gone](gone.md)\n');
    mkdirSync(join(hurt, 'guide', 'images'), { recursive: true });
    writeFileSync(join(hurt, 'guide', 'images', 'unused.png'), 'png');
    writeFileSync(join(hurt, 'stray.md'), '# Stray\n');
    const questions = join(hurt, 'guide', 'questions.md');
    writeFileSync(questions, `${readFileSync(questions, 'utf8')}\n![The first screen](images/mainnet-proof/mainnet-00-start.png)\n\nNo caption in italics.\n`);
    const found = treeProblems(hurt);
    assert.ok(found.some((f) => /^guide\/questions\.md: the picture on line \d+ has no caption in italics under it$/.test(f)), JSON.stringify(found));
    for (const f of ['guide/orphan.md: not in the table of contents, so GitBook leaves it out', 'guide/orphan.md: gone.md leads to nothing', 'guide/images/unused.png: a picture no page shows', 'stray.md: in no space']) {
        assert.ok(found.includes(f), `${f} in ${JSON.stringify(found)}`);
    }
    // The YAML this script writes is the YAML it reads, and every plain value is one YAML reads as itself.
    assert.deepEqual(readYaml(yamlOf(siteOf())), siteOf());
    for (const v of ['BTC Migration Kit', 'Command line', './command-line']) assert.ok(plainSafe(v), v);
    for (const v of ['true', 'no', '1.5', 'a: b', 'a #b', '-x']) assert.ok(!plainSafe(v), v);
});
