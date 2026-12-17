// The kit's name, as a search engine reads it (15/12/2026): "BTC Migration Kit" and "btcmigrationkit"
// must name one thing. Every WebSite, Organization and WebApplication of the structured data names the
// kit BRAND, gives its other spellings (ALTERNATE_NAMES: the name as one word, the domain) and the
// Organization points to the kit's own pages elsewhere (SAME_AS); checkBrandLd holds every page to it
// and stops the build otherwise. Built once in a temporary folder, no network:
//
//   node --test web/brand-seo.test.mjs
//
//   PASSING   the sixteen home pages name the kit BRAND with its other spellings in their WebSite,
//             Organization and WebApplication, the Organization points to its GitHub organisation,
//             its repository, its crate and its npm module, the application to its publisher;
//   BREAKING  a name written otherwise, a missing or other alternateName, a sameAs over http, on
//             another host or not an address, a page with no WebSite or no Organization: each is
//             refused, named, before a page is written;
//   NEUTRAL   what a reader sees does not change: each home page's title, heading and og:title are its
//             dictionary's, the structured data keeps its entries in their order, and the CSP is the
//             one of before;
//   INVERSE   from the other spellings back to the name: each is the name in one word, the domain is
//             the site's host, the GitHub organisation and the npm scope are that word;
//   DERIVED   every page of the site that names the kit as an organisation or a website names it the
//             same way, as ORGANIZATION does; every page's title and og:site_name write the name one
//             way; the sixteen home titles open with it; the words added pass the kit's typography.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ALTERNATE_NAMES, GITHUB_ORG, ORGANIZATION, REPO, SAME_AS, SAME_AS_HOSTS, SITE, WEBSITE, WEB_DIR, build, checkBrandLd, csp, pathOf, tree, isPageFile } from './build.mjs';
import { BRAND } from './learn.mjs';
import { LANGUAGES, load } from './i18n/check.mjs';
import { CLAIMS, TYPOGRAPHY } from '../scripts/repo-checks.mjs';

let DIST;
let FILES;
test.before(() => {
  DIST = join(mkdtempSync(join(tmpdir(), 'bmk-web-brand-')), 'dist');
  build(DIST);
  FILES = tree(DIST);
});
test.after(() => rmSync(join(DIST, '..'), { recursive: true, force: true }));

const home = (lang) => FILES.get(join(pathOf(lang), 'index.html')).toString('utf8');
const ldOf = (html) => [...html.matchAll(/<script type="application\/ld\+json">(.*?)<\/script>/gs)].flatMap((m) => [JSON.parse(m[1])].flat());
const pages = () => [...FILES].filter(([p]) => isPageFile(p)).map(([p, b]) => [p, b.toString('utf8')]);
const unescape = (s) => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
/** A good page's structured data, to be spoiled one way at a time. */
const good = () => ldOf(home('en'));
const spoil = (type, change) => good().map((e) => (e['@type'] === type ? change(structuredClone(e)) : e));

test('PASSING: the sixteen home pages name the kit BRAND with its other spellings, and point to its own pages elsewhere', () => {
  for (const lang of LANGUAGES) {
    const ld = ldOf(home(lang));
    for (const type of ['WebSite', 'Organization', 'WebApplication']) {
      const e = ld.find((x) => x['@type'] === type);
      assert.ok(e, `${lang} ${type}`);
      assert.deepEqual([e.name, e.alternateName], [BRAND, ALTERNATE_NAMES], `${lang} ${type}`);
    }
    const org = ld.find((x) => x['@type'] === 'Organization');
    assert.deepEqual(org.sameAs, [GITHUB_ORG, REPO, 'https://crates.io/crates/bmk-core', 'https://www.npmjs.com/package/@btcmigrationkit/wasm'], lang);
    assert.equal(ld.find((x) => x['@type'] === 'WebApplication').publisher['@id'], ORGANIZATION['@id'], lang);
    assert.equal(ld.find((x) => x['@type'] === 'WebSite').publisher['@id'], ORGANIZATION['@id'], lang);
  }
  assert.equal(checkBrandLd(good()).length, good().length, 'a good page passes as it is');
});

test('BREAKING: a name written otherwise, other spellings, a sameAs that is not the kit\'s, a missing entry: each is refused, named', () => {
  const cases = [
    [spoil('WebSite', (e) => ({ ...e, name: 'BTC migration kit' })), /WebSite: name "BTC migration kit", not "BTC Migration Kit"/],
    [spoil('Organization', (e) => ({ ...e, name: 'btcmigrationkit' })), /Organization: name "btcmigrationkit"/],
    [spoil('WebApplication', (e) => ({ ...e, name: 'BTC-Migration-Kit' })), /WebApplication: name "BTC-Migration-Kit"/],
    [spoil('WebSite', (e) => { delete e.alternateName; return e; }), /WebSite: alternateName undefined/],
    [spoil('Organization', (e) => ({ ...e, alternateName: ['BMK'] })), /Organization: alternateName \["BMK"\]/],
    [spoil('Organization', (e) => ({ ...e, sameAs: [] })), /Organization: no sameAs/],
    [spoil('Organization', (e) => ({ ...e, sameAs: ['http://github.com/btcmigrationkit'] })), /sameAs http:\/\/github.com\/btcmigrationkit is not one of the kit's own pages/],
    [spoil('Organization', (e) => ({ ...e, sameAs: [...e.sameAs, 'https://www.youtube.com/@another'] })), /sameAs https:\/\/www.youtube.com\/@another is not one of the kit's own pages/],
    [spoil('Organization', (e) => ({ ...e, sameAs: ['github.com/btcmigrationkit'] })), /sameAs "github.com\/btcmigrationkit" is not an address/],
    [good().filter((e) => e['@type'] !== 'WebSite'), /names no WebSite or no Organization/],
    [good().filter((e) => e['@type'] !== 'Organization'), /names no WebSite or no Organization/],
  ];
  for (const [entries, message] of cases) assert.throws(() => checkBrandLd(entries), message, String(message));
});

test('NEUTRAL: what a reader sees is the dictionary\'s, the structured data keeps its order, and the CSP is the one of before', () => {
  for (const lang of LANGUAGES) {
    const html = home(lang);
    const t = load(lang);
    assert.equal(unescape(html.match(/<title>([^<]*)<\/title>/)[1]), t.meta.title, lang);
    assert.equal(unescape(html.match(/<meta property="og:title" content="([^"]*)">/)[1]), t.meta.og_title, lang);
    const h1 = unescape(html.match(/<h1>(.*?)<\/h1>/s)[1].replace(/<[^>]+>/g, '|')).replace(/\u00a0/g, ' ');
    assert.equal(h1, `|${t.hero.title_1}||${t.hero.title_2}|`.replace(/\u00a0/g, ' '), lang);
    assert.ok(!h1.includes(BRAND), `${lang}: the heading stays the question, the name is in the title and the header`);
    assert.deepEqual(ldOf(html).map((e) => e['@type']), ['WebApplication', 'FAQPage', 'Organization', 'WebSite', 'VideoObject'], lang);
  }
  assert.ok(!csp().includes('npmjs') && !csp().includes('crates.io'), 'the pages elsewhere are named, never loaded');
});

test('INVERSE: from the other spellings back to the name: one word, the site\'s host, the GitHub organisation and the npm scope', () => {
  const [word, domain] = ALTERNATE_NAMES;
  assert.equal(word, BRAND.toLowerCase().replace(/ /g, ''));
  assert.equal(domain, new URL(SITE).host);
  assert.equal(domain, `${word}.com`);
  assert.equal(new URL(GITHUB_ORG).pathname, `/${word}`);
  assert.ok(REPO.startsWith(`${GITHUB_ORG}/`));
  assert.ok(SAME_AS.some((u) => u.includes(`/@${word}/`)), 'the npm module sits under the scope of that word');
  for (const u of SAME_AS) assert.ok(SAME_AS_HOSTS.includes(new URL(u).host), u);
  assert.deepEqual(WEBSITE.alternateName, ORGANIZATION.alternateName);
});

test('DERIVED: every page names the kit one way, as ORGANIZATION does; the sixteen home titles open with the name; the words added pass the typography', () => {
  const all = pages();
  assert.ok(all.length > 300, `${all.length} pages`);
  let organisations = 0;
  for (const [path, html] of all) {
    const site = html.match(/<meta property="og:site_name" content="([^"]*)">/);
    if (site) assert.equal(site[1], BRAND, path);
    for (const m of html.matchAll(/btc[ -]?migration[ -]?kit/gi)) {
      assert.ok(m[0] === BRAND || m[0] === 'btc-migration-kit' || m[0] === 'btcmigrationkit', `${path}: ${m[0]}`);
    }
    for (const e of ldOf(html)) {
      for (const o of [e, e.author, e.publisher].filter((x) => x?.['@type'] === 'Organization')) {
        organisations += 1;
        assert.deepEqual(o.alternateName, ALTERNATE_NAMES, path);
        assert.deepEqual(o.sameAs, SAME_AS, path);
        assert.equal(o.name, BRAND, path);
      }
      if (e['@type'] === 'WebSite') assert.deepEqual([e.name, e.alternateName], [BRAND, ALTERNATE_NAMES], path);
    }
  }
  assert.ok(organisations > 300, `${organisations} organisations named`);
  for (const lang of LANGUAGES) assert.ok(home(lang).match(/<title>([^<]*)<\/title>/)[1].startsWith(BRAND), lang);
  const added = readFileSync(join(WEB_DIR, 'build.mjs'), 'utf8').match(/\/\*\* The other spellings[\s\S]*?function jsonLd/)[0];
  assert.ok(!TYPOGRAPHY.test(added) && !CLAIMS.test(added), 'the typography and the claims of the kit');
  assert.ok(!/\bfree\b|\bhack/i.test(added), 'no word the kit keeps out');
});
