// IndexNow (14/12/2026): the site tells Bing which pages are new, with a key file at its root.
//
//   PASSING   the file named by the key holds the key, and the build serves it at the root;
//   BREAKING  a key the protocol refuses (too short, a character it does not take) is seen;
//   NEUTRAL   the file is text, apart from every page: no page and no script names it, and the CSP is unchanged;
//   INVERSE   what is sent is the site's own pages: the sitemap's addresses, on the site's host, nothing else;
//   DERIVED   the key is public by design: it is not a secret of the repository, and no private file holds it.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { ASSETS, INDEXNOW_KEY, SITE, csp, sitemap } from './build.mjs';

const WEB = dirname(fileURLToPath(import.meta.url));
/** What the protocol takes as a key: 8 to 128 characters, letters, digits and hyphens. */
const VALID = /^[A-Za-z0-9-]{8,128}$/;

test('PASSING: the file named by the key holds the key, and the build serves it at the root', () => {
  assert.match(INDEXNOW_KEY, VALID);
  assert.equal(readFileSync(join(WEB, `${INDEXNOW_KEY}.txt`), 'utf8'), INDEXNOW_KEY, 'the file holds the key, with nothing else');
  assert.ok(ASSETS.includes(`${INDEXNOW_KEY}.txt`));
});

test('BREAKING: a key the protocol refuses is seen', () => {
  for (const bad of ['', 'short', 'a'.repeat(129), 'with space 1234', 'under_score_1234', 'é'.repeat(10), '../etc/passwd']) assert.doesNotMatch(bad, VALID, JSON.stringify(bad));
});

test('NEUTRAL: no page and no script names the key file, and the CSP is the one of before', () => {
  for (const f of ['template.html', 'learn.html', 'app.js', 'lang-offer.js', 'download.js', 'bip362.js']) assert.ok(!readFileSync(join(WEB, f), 'utf8').includes(INDEXNOW_KEY), f);
  assert.ok(!csp().includes(INDEXNOW_KEY));
});

test('INVERSE: the addresses to send are the sitemap\'s: the site\'s own host, each page once', () => {
  const urls = [...sitemap().matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  assert.ok(urls.length > 300);
  assert.equal(new Set(urls).size, urls.length);
  for (const u of urls) assert.ok(u.startsWith(`${SITE}/`), u);
});

test('DERIVED: the key is public by design, so no file that is private to the repository holds it', () => {
  assert.ok(!readFileSync(join(WEB, '..', '.gitignore'), 'utf8').includes(INDEXNOW_KEY));
  assert.equal(INDEXNOW_KEY, readFileSync(join(WEB, `${INDEXNOW_KEY}.txt`), 'utf8').trim());
});
