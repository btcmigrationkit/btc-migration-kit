// The offer of the visitor's language (lang-offer.js), as lockerprotocol.com makes it.
//
//   PASSING   a browser in another language of the site is offered it, on every kind of page;
//   BREAKING  a language the site does not serve, or none readable, gets no offer;
//   NEUTRAL   nothing is kept on the device, nothing redirects, a visitor already in their language sees nothing;
//   INVERSE   from one page of the site to the next there is no offer, from another site there is one;
//   DERIVED   the sixteen languages have their words, and every page has the script and the links it needs.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { renderBip, renderDownload, renderHub, renderPage } from './build.mjs';
import { LANGUAGES } from './i18n/check.mjs';
import { TEXTS, drawOffer, offeredLanguage, primaryLanguage } from './lang-offer.js';

const WEB = dirname(fileURLToPath(import.meta.url));
const read = (f) => readFileSync(join(WEB, f), 'utf8');
const ORIGIN = 'https://btcmigrationkit.com';

/** A document that keeps what the offer draws, enough to read it back and to press its buttons. */
function fakeDocument() {
  const node = (tag) => ({ tag, attributes: {}, children: [], textContent: '', innerHTML: '', listeners: {}, removed: false,
    setAttribute(n, v) { this.attributes[n] = v; }, append(...c) { this.children.push(...c); },
    addEventListener(e, f) { this.listeners[e] = f; }, remove() { this.removed = true; } });
  return { createElement: node, body: node('body') };
}

test('PASSING: a French browser on the English page is offered French, in French, to the same page', () => {
  assert.equal(offeredLanguage(['fr-FR', 'fr', 'en'], 'en', '', ORIGIN), 'fr');
  const doc = fakeDocument();
  const card = drawOffer(doc, 'fr', '../fr/download/');
  const [question, answers] = card.children;
  assert.equal(question.textContent, 'Voir cette page en français ?');
  assert.deepEqual(answers.children.map((c) => [c.tag, c.textContent]), [['a', 'Oui, en français'], ['button', 'Non, merci']]);
  assert.equal(answers.children[0].attributes.href, '../fr/download/');
  assert.equal(doc.body.children[0], card);
  answers.children[1].listeners.click();
  assert.equal(card.removed, true, 'No closes it');
});

test('BREAKING: a language the site does not serve, or nothing readable, gets no offer', () => {
  assert.equal(offeredLanguage(['sv-SE', 'nl'], 'en', '', ORIGIN), null);
  assert.equal(offeredLanguage([undefined, '', '*', '__proto__', 'constructor'], 'en', '', ORIGIN), null);
  assert.equal(offeredLanguage(null, 'en', '', ORIGIN), null);
  assert.equal(primaryLanguage('zh-Hant-TW'), 'zh');
  assert.equal(primaryLanguage('iw-IL'), 'he');
});

test('NEUTRAL: a visitor in their language sees nothing, and the script keeps nothing and redirects nowhere', () => {
  assert.equal(offeredLanguage(['en-GB', 'fr'], 'en', '', ORIGIN), null, 'the first language served decides');
  assert.equal(offeredLanguage(['fr'], 'fr', '', ORIGIN), null);
  const script = read('lang-offer.js');
  assert.doesNotMatch(script, /localStorage|sessionStorage|document\.cookie|indexedDB|location\.(assign|replace)|location(\.href)?\s*=|\bfetch\(/);
});

test('INVERSE: from a page of the site there is no offer, from another site or a look-alike address there is one', () => {
  for (const from of [ORIGIN, `${ORIGIN}/`, `${ORIGIN}/fr/learn/`]) assert.equal(offeredLanguage(['fr'], 'en', from, ORIGIN), null, from);
  for (const from of ['https://lockerprotocol.com/', 'https://btcmigrationkit.com.example/', 'https://www.google.com/']) {
    assert.equal(offeredLanguage(['fr'], 'en', from, ORIGIN), 'fr', from);
  }
  for (const page of ['template.html', 'learn.html']) assert.match(read(page), /<meta name="referrer" content="same-origin">/, page);
});

test('DERIVED: each language of the site has its four words, and every page has the script and a link in each', () => {
  assert.deepEqual(Object.keys(TEXTS).sort(), [...LANGUAGES].sort());
  for (const [lang, t] of Object.entries(TEXTS)) assert.deepEqual(Object.keys(t).filter((k) => t[k]), ['question', 'yes', 'no', 'close'], lang);
  const pages = [renderPage('de', read('template.html'), 'a'.repeat(64)), renderDownload('de', read('learn.html')), renderHub('de', read('learn.html')), renderBip('de', read('learn.html'))];
  for (const html of pages) {
    assert.match(html, /<script type="module" src="[^"]*lang-offer\.js"><\/script>/);
    const menu = /<details class="langs"[\s\S]*?<\/details>/.exec(html)[0];
    for (const lang of LANGUAGES) assert.match(menu, new RegExp(`hreflang="${lang}"`), lang);
  }
});
