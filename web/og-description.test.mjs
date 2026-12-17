// The home page's card text (meta.og_description, 15/12/2026): what a link preview shows under the
// title and what the directories that list the kit (SaaSHub, Toolradar, Uneed) copy into their entry.
// It describes the whole kit (it finds the outputs whose public key is on the chain and moves them with
// the reader's own signer; open source, in the browser, as a CLI or a desktop app), never says free,
// and stays short enough for a card. web/i18n/check.mjs holds every language to it; built once in a
// temporary folder, no network:
//
//   node --test web/og-description.test.mjs
//
//   PASSING   each of the sixteen languages names BTC Migration Kit and BIP 362 in its card text, and
//             the i18n check finds no fault;
//   BREAKING  the word free and its translations (the sixteen card texts of before, each), a card text
//             without the kit's name, one over the limit: each is refused by the i18n check, named;
//   NEUTRAL   the other texts of the head and the hero are their own keys: the title, the meta
//             description, og:title, the WebApplication's description and the hero's eyebrow, which
//             keeps its words;
//   INVERSE   from the built page back to the dictionary: each home page's og:description, unescaped,
//             is its language's meta.og_description, and only the home page carries it;
//   DERIVED   every language's card text is at most OG_DESCRIPTION_MAX characters, passes the kit's
//             typography (no em dash, no emoji, no quantum), and has no breakable space before a sign.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { build, pathOf, tree, isPageFile } from './build.mjs';
import { FREE, FRENCH_SPACING, LANGUAGES, OG_DESCRIPTION_MAX, QUANTUM, TYPOGRAPHY_BANNED, check, load } from './i18n/check.mjs';

const BRAND = 'BTC Migration Kit';
const KEY = 'meta.og_description';

/** The card texts of before (main 8cf8782), each of which said free: the check must refuse them all. */
const BEFORE = {
  en: 'A free, open-source check for Bitcoin addresses, following BIP 362. It runs in your browser.',
  fr: "Une vérification gratuite et open source des adresses Bitcoin, selon le BIP 362. Elle s'exécute dans votre navigateur.",
  es: 'Una comprobación gratuita y de código abierto para direcciones de Bitcoin, según BIP 362. Se ejecuta en tu navegador.',
  pt: 'Uma verificação gratuita e de código aberto para endereços Bitcoin, segundo o BIP 362. Roda no seu navegador.',
  de: 'Eine kostenlose Open-Source-Prüfung für Bitcoin-Adressen nach BIP 362. Sie läuft in Ihrem Browser.',
  it: 'Una verifica gratuita e open source per indirizzi Bitcoin, secondo il BIP 362. Funziona nel tuo browser.',
  ru: 'Бесплатная проверка биткоин-адресов с открытым исходным кодом, по BIP 362. Работает в вашем браузере.',
  tr: "Bitcoin adresleri için ücretsiz, açık kaynaklı bir kontrol, BIP 362'ye göre. Tarayıcınızda çalışır.",
  id: 'Pemeriksaan alamat Bitcoin yang gratis dan open source, sesuai BIP 362. Berjalan di browser Anda.',
  vi: 'Công cụ kiểm tra địa chỉ Bitcoin miễn phí, mã nguồn mở, theo BIP 362. Chạy trong trình duyệt của bạn.',
  ja: 'BIP 362に沿った、無料でオープンソースのビットコインアドレス確認ツール。ブラウザ内で動作します。',
  ko: 'BIP 362를 따르는 무료 오픈소스 비트코인 주소 확인 도구. 브라우저에서 실행됩니다.',
  zh: '免费、开源的比特币地址检查工具，遵循 BIP 362，在你的浏览器中运行。',
  ar: 'فحص مجاني ومفتوح المصدر لعناوين بيتكوين، وفق BIP 362. يعمل في متصفحك.',
  he: 'בדיקה חינמית בקוד פתוח לכתובות ביטקוין, לפי BIP 362. פועלת בדפדפן שלכם.',
  hi: 'बिटकॉइन पतों के लिए मुफ़्त, ओपन-सोर्स जाँच, BIP 362 के अनुसार। यह आपके ब्राउज़र में चलती है।',
};

let DIST;
let FILES;
test.before(() => {
  DIST = join(mkdtempSync(join(tmpdir(), 'bmk-web-og-')), 'dist');
  build(DIST);
  FILES = tree(DIST);
});
test.after(() => rmSync(join(DIST, '..'), { recursive: true, force: true }));

const home = (lang) => FILES.get(join(pathOf(lang), 'index.html')).toString('utf8');
const unescape = (s) => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const meta = (html, attr, name) => {
  const m = html.match(new RegExp(`<meta ${attr}="${name}" content="([^"]*)">`));
  return m && unescape(m[1]);
};
const ldOf = (html) => [...html.matchAll(/<script type="application\/ld\+json">(.*?)<\/script>/gs)].flatMap((m) => [JSON.parse(m[1])].flat());
const og = (lang) => load(lang).meta.og_description;
/** A language's dictionary with its card text replaced. */
const withOg = (lang, text) => {
  const dict = load(lang);
  dict.meta.og_description = text;
  return dict;
};
const ogFaults = (lang, dict) => check(lang, dict).filter((f) => f.includes(KEY));

test('PASSING: each language names BTC Migration Kit and BIP 362 in its card text, and the i18n check finds no fault', () => {
  for (const lang of LANGUAGES) {
    assert.ok(og(lang).includes(BRAND), `${lang}: ${og(lang)}`);
    assert.ok(og(lang).includes('BIP 362'), lang);
    assert.deepEqual(check(lang), [], lang);
  }
});

test('BREAKING: free and its translations, a missing name, a text over the limit: each is refused, named', () => {
  for (const lang of LANGUAGES) {
    // The sixteen texts of before, as they were: each says free in its own language.
    assert.ok(FREE.some((w) => w.test(BEFORE[lang])), `${lang}: FREE misses ${BEFORE[lang]}`);
    const before = ogFaults(lang, withOg(lang, BEFORE[lang]));
    assert.ok(before.some((f) => f.startsWith(`${lang}: ${KEY} says free`)), `${lang}: ${before}`);
    // The same text opened by the kit's name: refused for the word alone.
    const named = ogFaults(lang, withOg(lang, `${BRAND}. ${BEFORE[lang]}`));
    assert.ok(named.length > 0 && named.every((f) => f.startsWith(`${lang}: ${KEY} says free`)), `${lang}: ${named}`);
    // Without the name, or too long.
    // The general check of the names kept (KEEP) says it too, beside the card's own rule.
    assert.deepEqual(ogFaults(lang, withOg(lang, og(lang).replace(BRAND, 'The kit'))), [`${lang}: ${KEY} drops "${BRAND}"`, `${lang}: ${KEY} does not name ${BRAND}`], lang);
    assert.deepEqual(ogFaults(lang, withOg(lang, og(lang).padEnd(OG_DESCRIPTION_MAX + 1, '.'))), [`${lang}: ${KEY} is longer than ${OG_DESCRIPTION_MAX} characters`], lang);
  }
  for (const word of ['Free', 'FREE', 'gratuite', 'gratuitos', 'gratuitamente', 'kostenlose', 'gratis', 'ücretsiz', 'miễn phí', 'бесплатно', '無料', '免費', '무료', 'مجانًا', 'חינם', 'मुफ्त', 'निःशुल्क']) {
    assert.ok(FREE.some((w) => w.test(`BTC Migration Kit, ${word}.`)), word);
  }
});

test('NEUTRAL: the other texts of the head and the hero are their own keys, the eyebrow keeps its words', () => {
  for (const lang of LANGUAGES) {
    const html = home(lang);
    const t = load(lang);
    assert.equal(unescape(html.match(/<title>([^<]*)<\/title>/)[1]), t.meta.title, lang);
    assert.equal(meta(html, 'name', 'description'), t.meta.description, lang);
    assert.equal(meta(html, 'property', 'og:title'), t.meta.og_title, lang);
    assert.equal(ldOf(html).find((e) => e['@type'] === 'WebApplication').description, t.meta.description, lang);
    assert.notEqual(t.meta.description, t.meta.og_description, lang);
    assert.ok(html.includes(`</span>${t.hero.eyebrow.replace(/'/g, '&#39;')}</p>`), `${lang}: eyebrow`);
    assert.deepEqual(Object.keys(t.meta), ['title', 'description', 'og_title', 'og_description'], lang);
  }
  // The eyebrow is not the card text: its words stay as they were.
  assert.equal(load('en').hero.eyebrow, 'Free, open-source address check');
});

test('INVERSE: each home page og:description, unescaped, is its language meta.og_description, and only the home page carries it', () => {
  for (const lang of LANGUAGES) {
    assert.equal(meta(home(lang), 'property', 'og:description'), og(lang), lang);
  }
  const homes = new Set(LANGUAGES.map((l) => join(pathOf(l), 'index.html')));
  for (const [path, bytes] of FILES) {
    if (!isPageFile(path) || homes.has(path)) continue;
    const html = bytes.toString('utf8');
    for (const lang of LANGUAGES) assert.ok(!html.includes(`content="${og(lang).replace(/'/g, '&#39;')}"`), `${path} carries the ${lang} card text`);
  }
});

test('DERIVED: every card text is within the limit and passes the kit typography', () => {
  for (const lang of LANGUAGES) {
    const text = og(lang);
    assert.ok([...text].length <= OG_DESCRIPTION_MAX, `${lang}: ${[...text].length}`);
    assert.ok([...text].length >= 60, `${lang}: too short to describe the kit`);
    for (const word of [...TYPOGRAPHY_BANNED, QUANTUM]) assert.ok(!word.test(text), `${lang}: ${word}`);
    assert.ok(!/post-?quantum|quantum-?safe/i.test(text), lang);
    if (lang === 'fr') assert.ok(!FRENCH_SPACING.test(text), lang);
  }
});
