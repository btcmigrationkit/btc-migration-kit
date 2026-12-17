// The header and the figures that open every page of the site (btcmigrationkit.com), as the owner asked
// on 2026-12-13: a menu at the top with Check, Learn, Download and Docs in the header itself, and the
// figures at the head of every page ("when you arrive, you see figures"). Built once in a temporary
// folder, no network:
//
//   node --test web/header.test.mjs
//
//   PASSING  every page (the home page, the download page, the page for custodians, the page on
//            BIP 362, the list of articles and each article, in the sixteen languages, and the 404
//            page) opens with the
//            header: the kit's mark, then Check, Learn, Docs, For custodians (added on 2026-12-13) and
//            Download, each with its icon and its word in the page's language, Download the main
//            action, then the language button, and the same five in the phone's menu; the
//            page the reader is on is marked; the main content opens with the figures: the band of
//            the first counter on every page (on the home page too since 2026-12-15, so that its hero
//            and the presentation video fit the first screen), the home page's three counters under
//            its address check;
//   BREAKING  a page without the header, without one of the buttons or with them out of order, a
//            button that leads elsewhere (another language, another page, another site), an icon
//            loaded from another origin (in a page or in the stylesheet), a page whose main content
//            does not open with the figures, a band that shows another value, two pages marked, a
//            language without the header's words: each refused, the fault named;
//   NEUTRAL   without the header's buttons, the phone's menu and the figures, every page is the page
//            built without them, byte for byte (the address check, its data and its script, the
//            download page's files and sums, the footer); the CSP is the one of before; each page
//            runs the scripts it ran before, and no other;
//   INVERSE  each figure, read back from the page, is its value in the census file; each button leads
//            to the page that names it, in the same language, and that page marks it; the band leads
//            to the method of the home page's counters, inside its disclosure;
//   DERIVED   the header's icons are Lucide's, drawn inline from web/icons.js; the styles of the header,
//            the menu and the band use the sides of the reading direction (none says left or right),
//            so that Arabic and Hebrew mirror them, and the arrows turn; the new words pass each
//            language's check, in its own script, with no em dash and no word the kit keeps out; the
//            block line of the figures is the start of the source sentence in every language; Hindi
//            groups the digits the Indian way, Arabic writes the digits of its other texts. (Laid out
//            in a browser, the header holds on one line at 1280 px, folds on a phone and mirrors in
//            Arabic and Hebrew: web/smoke.mjs.)

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, posix } from 'node:path';
import { HEADER_BUTTONS, SIGNING_POLICY, WEB_DIR, build, csp, bipPath, custodyPath, downloadPath, learnPath, pathOf, renderArticle, renderBip, renderCustody, renderDownload, renderHub, renderNotFound, renderPage, tree, isPageFile } from './build.mjs';
import { withoutAllowed } from './authors.mjs';
import { DOCS, LATEST, RELEASE, SIGNATURES, SUMS, offeredFiles, releaseUrl } from './download.mjs';
import { LEVELS, loadCensus } from './census.mjs';
import { ARTICLES } from './learn.mjs';
import { LUCIDE, iconSvg } from './icons.js';
import { FEAR, LANGUAGES, QUANTUM, RTL, SAFETY, URGENCY, check, load } from './i18n/check.mjs';
import { CLAIMS, NAMES, TYPOGRAPHY } from '../scripts/repo-checks.mjs';

const CENSUS = loadCensus();
let FILES;
let DIST;
test.before(() => {
  DIST = join(mkdtempSync(join(tmpdir(), 'bmk-web-header-')), 'dist');
  build(DIST);
  FILES = tree(DIST);
});
test.after(() => rmSync(join(DIST, '..'), { recursive: true, force: true }));

const escaped = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const unescaped = (s) => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const has = (faults, wanted) => assert.ok(faults.some((f) => (wanted instanceof RegExp ? wanted.test(f) : f === wanted)), `${wanted}: ${faults.join(' | ')}`);

/** The file and the anchor a link of the page `from` leads to: folders end with index.html. */
function resolve(from, href) {
  if (/^https?:\/\//.test(href)) return href;
  const [path, anchor] = href.split('#');
  let p = href.startsWith('/') ? path.slice(1) : path === '' ? from : posix.join(posix.dirname(from), path);
  if (p === '.' || p === './') p = '';
  if (p.startsWith('./')) p = p.slice(2);
  if (p === '' || p.endsWith('/')) p += 'index.html';
  return anchor === undefined ? p : `${p}#${anchor}`;
}

/** Every page of the site: its file, its language and what it is. */
function pages() {
  return [...FILES.keys()].filter((n) => isPageFile(n)).sort().map((name) => {
    const html = FILES.get(name).toString('utf8');
    const lang = html.match(/<html lang="([a-z]{2})"/)[1];
    const kind = name === '404.html' ? 'notfound' : name === `${pathOf(lang)}index.html` ? 'home' : name === `${downloadPath(lang)}index.html` ? 'download' : name === `${custodyPath(lang)}index.html` ? 'custody' : name === `${bipPath(lang)}index.html` ? 'bip' : name === `${learnPath(lang)}index.html` ? 'learn' : 'article';
    return { name, html, lang, kind };
  });
}
const pageOf = (name) => pages().find((p) => p.name === name);

/** Where each button of a page in `lang` leads, as a file of the site and its anchor. */
const targets = (lang) => ({ check: `${pathOf(lang)}index.html#check`, learn: `${learnPath(lang)}index.html`, docs: DOCS, custody: `${custodyPath(lang)}index.html`, download: `${downloadPath(lang)}index.html` });
/** The words of each button, in a language. */
const words = (dict) => ({ check: dict.header.check, learn: dict.learn.nav, docs: dict.header.docs, custody: dict.custody.nav, download: dict.download.nav });
/** The button a kind of page marks, and how: the address check is the home page, an article belongs to the articles. */
const MARKED = { home: ['check', 'page'], learn: ['learn', 'page'], article: ['learn', 'true'], download: ['download', 'page'], custody: ['custody', 'page'], bip: null, notfound: null };

/** The buttons of the header's row or of the phone's menu: what each is, where it leads, how it is marked. */
function buttonsOf(html, which) {
  const re = which === 'row' ? /<nav class="top-nav" aria-label="([^"]*)">([\s\S]*?)<\/nav>/ : /<nav class="menu-panel" aria-label="([^"]*)">([\s\S]*?)<\/nav>/;
  const header = html.match(/<header class="top">[\s\S]*?<\/header>/)?.[0] ?? '';
  const m = header.match(re);
  if (!m) return null;
  return {
    label: unescaped(m[1]),
    links: [...m[2].matchAll(/<a class="([a-z-]+)" href="([^"]*)"(?: aria-current="([a-z]+)")?>([\s\S]*?)<\/a>/g)].map(([, cls, href, current, inner]) => ({
      key: HEADER_BUTTONS.find((b) => b.cls === cls)?.key ?? cls, cls, href: unescaped(href), current: current ?? null, inner,
    })),
  };
}

/** What is wrong with a page's header: missing, out of order, a button missing, misplaced, leading
 * elsewhere, in other words or without its icon, the wrong page marked, a phone menu that needs a
 * script, anything loaded from another origin. */
function headerFaults({ name, html, lang, kind }) {
  const header = html.match(/<header class="top">([\s\S]*?)<\/header>/);
  if (!header) return ['no header'];
  const faults = [];
  const h = header[1];
  const body = html.indexOf('<body');
  if (html.indexOf('<main') < html.indexOf('<header class="top">')) faults.push('the header comes after the main content');
  if (html.slice(body, html.indexOf('<header class="top">')).replace(/<a class="(skip|gh-ribbon)"[\s\S]*?<\/a>/g, '').replace(/<body[^>]*>/, '').trim() !== '') faults.push('something comes before the header');
  const parts = [['the mark', '<a class="logo"'], ['the row of buttons', '<nav class="top-nav"'], ['the language button', '<details class="langs"'], ['the phone menu', '<details class="nav-menu"']];
  const at = parts.map(([, x]) => h.indexOf(x));
  parts.forEach(([what], i) => at[i] < 0 && faults.push(`the header has no ${what.replace(/^the /, '')}`));
  if (at.every((i) => i >= 0) && at.some((i, k) => k > 0 && i < at[k - 1])) faults.push('the header is out of order');
  const dict = load(lang);
  const want = targets(lang);
  const said = words(dict);
  for (const which of ['row', 'menu']) {
    const b = buttonsOf(html, which);
    if (!b) continue;
    if (b.label !== dict.header.nav) faults.push(`the ${which} is named "${b.label}", not "${dict.header.nav}"`);
    const keys = b.links.map((l) => l.key);
    for (const x of HEADER_BUTTONS) if (!keys.includes(x.key)) faults.push(`the ${which} has no ${x.key} button`);
    const order = HEADER_BUTTONS.map((x) => x.key).filter((k) => keys.includes(k));
    if (keys.join() !== order.join()) faults.push(`the ${which}'s buttons are in the order ${keys.join(', ')}`);
    for (const l of b.links) {
      const spec = HEADER_BUTTONS.find((x) => x.key === l.key);
      if (!spec) continue;
      const to = resolve(name, l.href);
      if (to !== want[l.key]) faults.push(`${which}: ${l.key} leads to ${to}, not ${want[l.key]}`);
      if (!l.inner.includes(`<span>${escaped(said[l.key])}</span>`)) faults.push(`${which}: ${l.key} does not say "${said[l.key]}"`);
      if (!l.inner.startsWith(iconSvg(spec.icon, 16))) faults.push(`${which}: ${l.key} has not its icon`);
    }
    const marked = b.links.filter((l) => l.current).map((l) => `${l.key}:${l.current}`);
    const wanted = MARKED[kind] ? [MARKED[kind].join(':')] : [];
    if (marked.join() !== wanted.join()) faults.push(`the ${which} marks ${marked.join(', ') || 'nothing'}, not ${wanted.join(', ') || 'nothing'}`);
  }
  if (h.includes('<details class="nav-menu"') && !/<details class="nav-menu" name="top-menu"><summary aria-label="[^"]+">/.test(h)) faults.push('the phone menu is not a <details> with a named <summary>');
  for (const m of h.matchAll(/<(?:img|use|image|link|script|source|iframe|object|embed)\b[^>]*?\b(?:src|href|xlink:href|srcset|data)="([^"]+)"/g)) {
    if (/^(?:[a-z][a-z0-9+.-]*:)?\/\//i.test(m[1])) faults.push(`the header loads ${m[1]}`);
  }
  for (const m of h.matchAll(/url\(\s*['"]?((?:[a-z][a-z0-9+.-]*:)?\/\/[^'")\s]+)/gi)) faults.push(`the header loads ${m[1]}`);
  return faults;
}

/** What the stylesheet loads from another origin: an @import or a url() of another site. */
function cssFaults(css) {
  const faults = [];
  for (const m of css.matchAll(/@import\s+(?:url\()?\s*['"]?([^'")\s;]+)/gi)) faults.push(`style.css imports ${m[1]}`);
  for (const m of css.matchAll(/url\(\s*['"]?((?:[a-z][a-z0-9+.-]*:)?\/\/[^'")\s]+)/gi)) faults.push(`style.css loads ${m[1]}`);
  return faults;
}

/** The numbers as each language writes them, computed here apart from web/census.mjs. */
function written(lang, c = CENSUS) {
  const loc = lang === 'ar' ? 'ar-u-nu-latn' : lang;
  return {
    btc: (sats) => new Intl.NumberFormat(loc, { maximumFractionDigits: 0 }).format(Math.round(sats / 1e8)),
    share: (sats) => new Intl.NumberFormat(loc, { style: 'percent', minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(sats / c.total.sats),
    height: new Intl.NumberFormat(loc).format(c.height),
    date: new Intl.DateTimeFormat(loc, { dateStyle: 'long', timeZone: 'UTC' }).format(new Date(c.block_time)),
  };
}

/** The figures a page opens with: the home page's three counters or the band of the first one. */
function figuresOf(html) {
  const main = html.match(/<main\b[^>]*>\n?([\s\S]*?)<\/main>/)?.[1] ?? '';
  const home = main.match(/^\s*<section class="census-top" id="census"[\s\S]*?<\/section>/);
  const band = main.match(/^\s*<section class="census-band lv-visible"[\s\S]*?<\/section>/);
  const section = (home ?? band)?.[0] ?? null;
  if (!section) return { first: false, kind: null, section: null, figures: [] };
  const figures = home
    ? [...section.matchAll(/<li class="tally lv-([a-z]+)">[\s\S]*?<data value="(\d+)">([^<]+)<\/data> BTC<\/b><span class="tally-share">([\s\S]*?)<\/span>/g)].map(([, key, sats, btc, share]) => ({ key, sats: Number(sats), btc: unescaped(btc), share: unescaped(share.replace(/<[^>]+>/g, '')) }))
    : [...section.matchAll(/<data value="(\d+)">([^<]+)<\/data> BTC<\/b><span class="band-share">([\s\S]*?)<\/span>/g)].map(([, sats, btc, share]) => ({ key: 'visible', sats: Number(sats), btc: unescaped(btc), share: unescaped(share.replace(/<[^>]+>/g, '')) }));
  const at = (home ? section.match(/<p class="census-at">([\s\S]*?)<\/p>/) : section.match(/<span class="band-at"[^>]*>([\s\S]*?)<\/span><a /))?.[1] ?? '';
  return {
    first: true,
    kind: home ? 'counters' : 'band',
    section,
    figures,
    height: Number(section.match(/data-height="(\d+)"/)?.[1]),
    at: unescaped(at.replace(/<[^>]+>/g, '')),
    atHeight: unescaped(at.match(/<bdi>([^<]+)<\/bdi>/)?.[1] ?? ''),
    time: section.match(/<time datetime="([^"]+)">/)?.[1],
    method: unescaped(section.match(/<a class="band-method" href="([^"]+)">/)?.[1] ?? ''),
  };
}

/** The home page's three counters, where they are (under the address check since 2026-12-15). */
function countersOf(html) {
  const section = html.match(/<section class="census-top" id="census"[\s\S]*?<\/section>/)?.[0];
  return section ? figuresOf(`<main>${section}</main>`) : null;
}

/** What is wrong with the figures a page opens with, and with the home page's counters: none, in the
 * wrong place, another value. */
function figuresFaults({ name, html, lang, kind }, c = CENSUS) {
  const band = figuresOf(html);
  if (!band.first || band.kind !== 'band') return ['the main content does not open with the band of the figures'];
  const faults = [];
  const checked = [[band, ['visible']]];
  if (kind === 'home') {
    const counters = countersOf(html);
    if (!counters) return ['the home page has no counters'];
    if (html.indexOf('id="census"') < html.indexOf('id="check"')) faults.push('the counters come before the address check');
    checked.push([counters, LEVELS.map((l) => l.key)]);
  }
  for (const [f, keys] of checked) faults.push(...figureFaults(name, lang, f, keys, c));
  return faults;
}

/** What is wrong with one set of figures (the band, or the home page's counters). */
function figureFaults(name, lang, f, keys, c) {
  const faults = [];
  const w = written(lang, c);
  if (f.figures.map((x) => x.key).join() !== keys.join()) faults.push(`the figures are ${f.figures.map((x) => x.key).join(', ')}`);
  const dict = load(lang);
  for (const x of f.figures) {
    const level = c.levels[x.key];
    if (!level) continue;
    if (x.sats !== level.sats || x.btc !== w.btc(level.sats)) faults.push(`the ${f.kind} shows ${x.btc} BTC (${x.sats} sats) for ${x.key}, the census ${w.btc(level.sats)} BTC (${level.sats} sats)`);
    const share = dict.census.share.replace('{p}', w.share(level.sats));
    if (x.share !== share) faults.push(`the ${f.kind} says "${x.share}" for ${x.key}, the census "${share}"`);
  }
  if (f.height !== c.height || f.time !== c.block_time) faults.push(`the ${f.kind} is at block ${f.height} of ${f.time}, the census at ${c.height} of ${c.block_time}`);
  const at = dict.census.at.replace('{height}', w.height).replace('{date}', w.date);
  if (f.at !== at) faults.push(`the ${f.kind} says "${f.at}", not "${at}"`);
  if (f.kind === 'band' && resolve(name, f.method) !== `${pathOf(lang)}index.html#census-method`) faults.push(`the band leads to ${resolve(name, f.method)}, not the method of the home page's counters`);
  return faults;
}

// ---- PASSING ---------------------------------------------------------------------------------------

test('PASSING: every page, in the sixteen languages, opens with the header: the mark, then Check, Learn, Docs and Download with their icons and words, then the language button, the same four in the phone\'s menu, the page the reader is on marked', () => {
  const all = pages();
  assert.equal(all.length, (5 + ARTICLES.length) * LANGUAGES.length + 1, 'every page and the 404 page');
  const kinds = {};
  for (const p of all) {
    assert.deepEqual(headerFaults(p), [], p.name);
    kinds[p.kind] = (kinds[p.kind] ?? 0) + 1;
  }
  assert.deepEqual(kinds, { home: 16, learn: 16, article: 16 * ARTICLES.length, download: 16, custody: 16, bip: 16, notfound: 1 });
  // In the order the owner gave them, the page for custodians before Download, which stays last: the
  // main action, styled as the site's main buttons.
  assert.deepEqual(HEADER_BUTTONS.map((b) => b.key), ['check', 'learn', 'docs', 'custody', 'download']);
  const css = readFileSync(join(WEB_DIR, 'style.css'), 'utf8');
  for (const sel of ['.top-nav .nav-dl {', '.menu-panel .nav-dl {']) {
    const rule = css.slice(css.indexOf(sel), css.indexOf('}', css.indexOf(sel)));
    assert.ok(rule.includes('background: var(--orange)') && rule.includes('color: var(--orange-ink)'), `${sel} is the main action`);
  }
  // The home page of each language, as a reader of it sees the header: its words, its targets.
  for (const lang of LANGUAGES) {
    const home = pageOf(`${pathOf(lang)}index.html`);
    const row = buttonsOf(home.html, 'row').links;
    assert.deepEqual(row.map((l) => [l.key, resolve(home.name, l.href)]), Object.entries(targets(lang)), lang);
    assert.equal(row.find((l) => l.key === 'check').href, '#check', `${lang}: Check stays on the home page`);
  }
});

test('PASSING: the main content of every page opens with the figures, the band of the first one; the home page shows its three counters under the address check', () => {
  for (const p of pages()) {
    assert.deepEqual(figuresFaults(p), [], p.name);
    const main = p.html.match(/<main\b[^>]*>\n?([\s\S]*?)<\/main>/)[1];
    // Nothing comes before them in the main content: not the crumbs, not the title, not the hero.
    assert.ok(/^\s*<section class="census-band/.test(main), p.name);
  }
  // On the home page, the bitcoins behind a key already visible come first, with their share, the
  // sentence that says what it means, and the block they were counted at.
  const home = countersOf(pageOf('index.html').html);
  assert.deepEqual([home.figures[0].key, home.figures[0].btc, home.figures[0].share], ['visible', '7,164,754', '35.63% of all bitcoins']);
  assert.ok(home.section.includes(`<span class="tally-text">${load('en').census.visible_text}</span>`));
  assert.equal(home.at, 'At block 975,019, on November 8, 2026.');
});

// ---- BREAKING --------------------------------------------------------------------------------------

test('BREAKING: a page without its header, a button missing, out of order, leading elsewhere or marked wrongly, an icon from another origin, a phone menu that needs a script: each refused, the fault named', () => {
  const home = pageOf('index.html');
  const fr = pageOf('fr/download/index.html');
  const article = pageOf(`ja/${learnPath('ja', ARTICLES[0].slug).slice(3)}index.html`);
  const nf = pageOf('404.html');
  for (const p of [home, fr, article, nf]) assert.deepEqual(headerFaults(p), [], p.name);
  const altered = (p, fn) => headerFaults({ ...p, html: fn(p.html) });
  const firstNav = (html) => html.match(/<nav class="top-nav"[\s\S]*?<\/nav>/)[0];
  const inRow = (html, fn) => html.replace(firstNav(html), fn(firstNav(html)));
  // No header at all, as the pages were before; the header after the main content.
  assert.deepEqual(altered(home, (h) => h.replace(/<header class="top">[\s\S]*?<\/header>\n/, '')), ['no header']);
  has(altered(fr, (h) => { const head = h.match(/<header class="top">[\s\S]*?<\/header>\n/)[0]; return h.replace(head, '').replace('</main>', `</main>${head}`); }), 'the header comes after the main content');
  // A button missing: Docs and Check, as the old menu had neither; the phone's menu missing.
  has(altered(home, (h) => inRow(h, (n) => n.replace(/<a class="nav-docs"[\s\S]*?<\/a>/, ''))), 'the row has no docs button');
  has(altered(fr, (h) => inRow(h, (n) => n.replace(/<a class="nav-check"[\s\S]*?<\/a>/, ''))), 'the row has no check button');
  has(altered(article, (h) => h.replace(/\n {4}<details class="nav-menu"[\s\S]*?<\/details>/, '')), 'the header has no phone menu');
  // Out of order: Learn after Docs.
  has(altered(home, (h) => inRow(h, (n) => { const l = n.match(/<a class="nav-learn"[\s\S]*?<\/a>/)[0]; const d = n.match(/<a class="nav-docs"[\s\S]*?<\/a>/)[0]; return n.replace(l, '\u0000').replace(d, l).replace('\u0000', d); })), "the row's buttons are in the order check, docs, learn, custody, download");
  // Leading elsewhere: Download to the English page from the French one, to the release on GitHub;
  // Check to another section; Docs to plain HTTP or to the repository; Learn to the download page.
  has(altered(fr, (h) => inRow(h, (n) => n.replace('href="../../fr/download/"', 'href="../../download/"'))), 'row: download leads to download/index.html, not fr/download/index.html');
  has(altered(fr, (h) => inRow(h, (n) => n.replace('href="../../fr/download/"', `href="${LATEST}"`))), `row: download leads to ${LATEST}, not fr/download/index.html`);
  has(altered(home, (h) => inRow(h, (n) => n.replace('href="#check"', 'href="#census"'))), 'row: check leads to index.html#census, not index.html#check');
  has(altered(home, (h) => inRow(h, (n) => n.replace(`href="${DOCS}"`, 'href="http://docs.btcmigrationkit.com"'))), 'row: docs leads to http://docs.btcmigrationkit.com, not https://docs.btcmigrationkit.com');
  has(altered(article, (h) => h.replace(new RegExp(`(<nav class="menu-panel"[\\s\\S]*?)href="${DOCS}"`), '$1href="https://github.com/btcmigrationkit/btc-migration-kit/tree/main/docs"')), /^menu: docs leads to https:\/\/github\.com\//);
  has(altered(nf, (h) => inRow(h, (n) => n.replace('href="/learn/"', 'href="/download/"'))), 'row: learn leads to download/index.html, not learn/index.html');
  // Marked wrongly: two buttons marked, or none on the download page.
  has(altered(fr, (h) => inRow(h, (n) => n.replace('<a class="nav-learn" href="../../fr/learn/">', '<a class="nav-learn" href="../../fr/learn/" aria-current="page">'))), 'the row marks learn:page, download:page, not download:page');
  has(altered(fr, (h) => h.replaceAll(' aria-current="page">', '>')), 'the row marks nothing, not download:page');
  // In other words: English on the French page.
  has(altered(fr, (h) => inRow(h, (n) => n.replace('<span>Vérifier</span>', '<span>Check</span>'))), 'row: check does not say "Vérifier"');
  // An icon from another origin: a picture of a CDN, a sprite of another site, a stylesheet's url().
  const cdn = 'https://unpkg.com/lucide-static@latest/icons/search.svg';
  const f1 = altered(home, (h) => inRow(h, (n) => n.replace(iconSvg('search', 16), `<img src="${cdn}" alt="">`)));
  has(f1, `the header loads ${cdn}`);
  has(f1, 'row: check has not its icon');
  has(altered(home, (h) => h.replace(/(<details class="nav-menu" name="top-menu"><summary aria-label="[^"]+">)/, '$1<svg><use href="https://cdn.jsdelivr.net/npm/lucide-static/sprite.svg#menu"/></svg>')), 'the header loads https://cdn.jsdelivr.net/npm/lucide-static/sprite.svg#menu');
  has(altered(home, (h) => h.replace('<header class="top">', '<header class="top"><span style="background:url(//cdn.example/x.svg)"></span>')), 'the header loads //cdn.example/x.svg');
  const css = readFileSync(join(WEB_DIR, 'style.css'), 'utf8');
  assert.deepEqual(cssFaults(css), []);
  assert.deepEqual(cssFaults(`@import url("https://cdn.jsdelivr.net/npm/lucide-static/font/lucide.css");\n${css}`), ['style.css imports https://cdn.jsdelivr.net/npm/lucide-static/font/lucide.css', 'style.css loads https://cdn.jsdelivr.net/npm/lucide-static/font/lucide.css']);
  assert.deepEqual(cssFaults(`${css}\n.nav-check::before { content: url(https://unpkg.com/lucide-static/icons/search.svg); }`), ['style.css loads https://unpkg.com/lucide-static/icons/search.svg']);
  // A phone menu that would need a script: a button instead of a <details>.
  has(altered(home, (h) => h.replace('<details class="nav-menu" name="top-menu"><summary', '<details class="nav-menu"><button type="button"')), 'the phone menu is not a <details> with a named <summary>');
});

test('BREAKING: a page whose main content does not open with the figures, or whose figures are not the census file\'s, is refused; so is a language without the header\'s words', () => {
  const home = pageOf('index.html');
  const learn = pageOf('de/learn/index.html');
  const dl = pageOf('hi/download/index.html');
  const nf = pageOf('404.html');
  for (const p of [home, learn, dl, nf]) assert.deepEqual(figuresFaults(p), [], p.name);
  const altered = (p, fn) => figuresFaults({ ...p, html: fn(p.html) });
  // No figures, as the learn pages were; the home page without its band, without its counters, or
  // with the counters before the address check.
  assert.deepEqual(altered(learn, (h) => h.replace(/<section class="census-band[\s\S]*?<\/section>\n/, '')), ['the main content does not open with the band of the figures']);
  assert.deepEqual(altered(home, (h) => h.replace(/<section class="census-band[\s\S]*?<\/section>\n/, '')), ['the main content does not open with the band of the figures']);
  assert.deepEqual(altered(home, (h) => h.replace(/ {2}<section class="census-top"[\s\S]*?<\/section>\n\n/, '')), ['the home page has no counters']);
  assert.deepEqual(altered(home, (h) => { const s = h.match(/ {2}<section class="census-top"[\s\S]*?<\/section>\n\n/)[0]; return h.replace(s, '').replace('  <section class="tool" id="check"', `${s}  <section class="tool" id="check"`); }), ['the counters come before the address check']);
  // The band after the crumbs, as a section further down would be.
  assert.deepEqual(altered(dl, (h) => { const s = h.match(/<section class="census-band[\s\S]*?<\/section>\n/)[0]; return h.replace(s, '').replace('</nav>\n<div class="dl-hero">', `</nav>\n${s}<div class="dl-hero">`); }), ['the main content does not open with the band of the figures']);
  // Another value: the band of the 404 page with a figure of its own, the home page's second counter changed.
  const sats = String(CENSUS.levels.visible.sats);
  has(altered(nf, (h) => h.replace(`<data value="${sats}">7,164,754</data>`, `<data value="${sats}">7,164,755</data>`)), /^the band shows 7,164,755 BTC/);
  has(altered(home, (h) => h.replace(`<data value="${CENSUS.levels.spend.sats}">`, `<data value="${CENSUS.levels.spend.sats + 1e8}">`)), /^the counters shows 12,941,835 BTC \(\d+ sats\) for spend/);
  has(altered(dl, (h) => h.replace('35.63%', '36.63%')), /^the band says ".*36\.63%.*" for visible/);
  has(altered(learn, (h) => h.replace('975.019', '975.020')), /^the band says ".*975\.020/);
  has(altered(learn, (h) => h.replace('href="../../de/#census-method"', 'href="../../#census-method"')), "the band leads to index.html#census-method, not the method of the home page's counters");
  // Another census than the file: a page built from it shows its figures, and the file refuses them.
  const other = structuredClone(CENSUS);
  other.levels.visible.sats += 1e8;
  other.levels.spend.sats -= 1e8;
  const learnTemplate = readFileSync(join(WEB_DIR, 'learn.html'), 'utf8');
  has(figuresFaults({ name: 'download/index.html', lang: 'en', kind: 'download', html: renderDownload('en', learnTemplate, other) }), /^the band shows 7,164,755 BTC/);
  // A language without the header's words, or with an empty one, is refused by its check.
  for (const [lang, key] of [['fr', 'check'], ['ar', 'docs']]) {
    const copy = structuredClone(load(lang));
    delete copy.header[key];
    has(check(lang, copy), `${lang}: header.${key} is missing`);
  }
  const empty = structuredClone(load('he'));
  empty.census.method = ' ';
  has(check('he', empty), 'he: census.method is empty');
  const placeholder = structuredClone(load('ja'));
  placeholder.census.at = placeholder.census.at.replace('{height}', '975019');
  has(check('ja', placeholder), 'ja: census.at changes the placeholders');
});

// ---- NEUTRAL ---------------------------------------------------------------------------------------

test('NEUTRAL: without the header\'s buttons, the phone\'s menu and the figures, every page is the page built without them, byte for byte; the download page\'s files and sums, the CSP and each page\'s scripts stay as they were', () => {
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  const learnTemplate = readFileSync(join(WEB_DIR, 'learn.html'), 'utf8');
  const bareHome = template.replace('    {{nav}}\n', '').replace('    {{menu}}\n', '').replace(/ {2}<section class="census-top"[\s\S]*?<\/section>\n\n/, '').replace('{{band}}', '');
  const bareLearn = learnTemplate.replace('    {{nav}}\n', '').replace('    {{menu}}\n', '').replace('{{figures}}', '');
  assert.notEqual(bareHome, template);
  assert.notEqual(bareLearn, learnTemplate);
  const strip = (html) => html.replace(/ {4}<nav class="top-nav"[\s\S]*?<\/nav>\n/, '').replace(/ {4}<details class="nav-menu"[\s\S]*?<\/details>\n/, '')
    .replace(/ {2}<section class="census-top"[\s\S]*?<\/section>\n\n/, '').replace(/<section class="census-band[\s\S]*?<\/section>\n/, '');
  for (const lang of LANGUAGES) {
    assert.equal(strip(renderPage(lang, template, '00', '0.8.1')), renderPage(lang, bareHome, '00', '0.8.1'), `${lang} home`);
    assert.equal(strip(renderDownload(lang, learnTemplate)), renderDownload(lang, bareLearn), `${lang} download`);
    assert.equal(strip(renderHub(lang, learnTemplate)), renderHub(lang, bareLearn), `${lang} learn`);
    assert.equal(strip(renderArticle(lang, learnTemplate, ARTICLES[3])), renderArticle(lang, bareLearn, ARTICLES[3]), `${lang} ${ARTICLES[3].slug}`);
    assert.equal(strip(renderCustody(lang, learnTemplate)), renderCustody(lang, bareLearn), `${lang} custodians`);
    assert.equal(strip(renderBip(lang, learnTemplate)), renderBip(lang, bareLearn), `${lang} BIP 362`);
  }
  assert.equal(strip(renderNotFound(learnTemplate)), renderNotFound(bareLearn), '404');
  // The address check: its wizard, its data and its script, once each on every home page, before
  // what the page says further down.
  for (const lang of LANGUAGES) {
    const html = pageOf(`${pathOf(lang)}index.html`).html;
    for (const id of ['check', 'steps-bar', 'wizard-body', 'integrity', 'page-data', 'module-version']) assert.equal(html.split(`id="${id}"`).length, 2, `${lang}: #${id}`);
    assert.ok(html.indexOf('id="check"') < html.indexOf('id="move"') && html.includes('<a class="skip" href="#check">'), lang);
  }
  // The download page: the eight files and the sums, at the version the page offers, nothing else of a release.
  const v = RELEASE.version;
  const nine = [`btc-migration-kit_${v}_macos_universal.dmg`, `btc-migration-kit_${v}_windows_x64-setup.exe`, `btc-migration-kit_${v}_linux_amd64.AppImage`, `btc-migration-kit_${v}_linux_amd64.deb`,
    `bmk-${v}-aarch64-apple-darwin.tar.gz`, `bmk-${v}-x86_64-apple-darwin.tar.gz`, `bmk-${v}-x86_64-unknown-linux-gnu.tar.gz`, `bmk-${v}-x86_64-pc-windows-msvc.zip`, SUMS];
  assert.deepEqual(offeredFiles(), nine);
  for (const lang of LANGUAGES) {
    const html = pageOf(`${downloadPath(lang)}index.html`).html;
    const downloads = [...html.matchAll(/<a [^>]*?href="([^"]+)"/g)].map((m) => unescaped(m[1])).filter((h) => h.includes('/releases/'));
    // The nine, and the maintainer's two signatures of the sums (from 0.1.2).
    assert.deepEqual(downloads.filter((h) => h.includes('/releases/download/')).sort(), [...nine, ...SIGNATURES].map((f) => releaseUrl(f)).sort(), lang);
    assert.equal(downloads.filter((h) => h === LATEST).length, 2, lang);
    // The figures lead home, never to a release.
    assert.ok(!figuresOf(html).section.includes('/releases/'), lang);
  }
  // The CSP of before (with the frame of YouTube's player since 2026-12-15, for the home page's video), the same on every page; each page runs the scripts it ran before, no style or
  // handler written in a tag.
  assert.equal(csp(), "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self'; frame-src https://www.youtube-nocookie.com; connect-src 'self' https://blockstream.info https://btcscan.org https://mempool.bitaroo.net https://mempool.ninja https://mempool.space; base-uri 'none'; form-action 'none'");
  const SCRIPTS = { home: ['type="application/ld+json"', 'type="application/json" id="page-data"', 'type="module" src="ROOTapp.js"', 'type="module" src="ROOTlang-offer.js"', 'type="module" src="ROOTvideo.js"'], download: ['type="application/ld+json"', 'type="module" src="ROOTdownload.js"', 'type="module" src="ROOTlang-offer.js"'], learn: ['type="application/ld+json"', 'type="module" src="ROOTlang-offer.js"'], article: ['type="application/ld+json"', 'type="module" src="ROOTlang-offer.js"'], custody: ['type="application/ld+json"', 'type="module" src="ROOTlang-offer.js"'], bip: ['type="application/ld+json"', 'type="application/json" id="page-data"', 'type="module" src="ROOTbip362.js"', 'type="module" src="ROOTlang-offer.js"'], notfound: [] }; // lang-offer.js (14/12): the offer of the visitor's language, on every page but the 404; video.js (15/12): the presentation video, on the home page (web/video.test.mjs)
  for (const p of pages()) {
    assert.ok(p.html.includes(`<meta http-equiv="Content-Security-Policy" content="${csp()}">`), p.name);
    const root = p.kind === 'notfound' ? '/' : '../'.repeat(p.name.split('/').length - 1);
    assert.deepEqual([...p.html.matchAll(/<script([^>]*)>/g)].map((m) => m[1].trim()), SCRIPTS[p.kind].map((x) => x.replace('ROOT', root)), p.name);
    assert.ok(!/ style=/.test(p.html) && !/ on[a-z]+=/.test(p.html), `${p.name}: no inline style or handler`);
    // The footer and its code signing policy, as before.
    assert.ok(p.html.match(/<footer class="site-foot">[\s\S]*?<\/footer>/)[0].includes(`<a class="foot-signing" href="${SIGNING_POLICY}">`), p.name);
  }
  // No script of the site touches the header or the figures.
  for (const f of ['app.js', 'model.js', 'download.js', 'bip362.js', 'bip362-model.js']) assert.ok(!/nav-menu|top-nav|census-band|census-top/.test(FILES.get(f).toString('utf8')), f);
});

// ---- INVERSE ---------------------------------------------------------------------------------------

test('INVERSE: each figure, read back from the page, is its value in the census file: the bitcoins, the share, the block and its date, in every language', () => {
  const digits = (s) => Number(s.replace(/[^\d]/g, ''));
  let read = 0;
  for (const p of pages()) {
    const f = figuresOf(p.html);
    for (const x of [...f.figures, ...(p.kind === 'home' ? countersOf(p.html).figures : [])]) {
      const level = CENSUS.levels[x.key];
      // The number the reader sees, its separators dropped, is the file's satoshis in whole bitcoins.
      assert.equal(digits(x.btc), Math.round(level.sats / 1e8), `${p.name} ${x.key}`);
      assert.equal(x.sats, level.sats, `${p.name} ${x.key}`);
      // The share, its digits read back (the words around it hold none), is the file's share to two decimals.
      assert.equal(digits(x.share), Math.round((level.sats / CENSUS.total.sats) * 10000), `${p.name} ${x.key} ${x.share}`);
      read += 1;
    }
    assert.equal(f.height, CENSUS.height, p.name);
    assert.equal(f.time, CENSUS.block_time, p.name);
    assert.equal(digits(f.atHeight), CENSUS.height, `${p.name}: ${f.at}`);
  }
  assert.equal(read, 16 * 3 + (16 * (5 + ARTICLES.length) + 1), 'three counters on each home page, one figure in the band of every page');
});

test('INVERSE: each button leads to the page that names it, in the same language, and that page marks it; the band leads to the method inside the home page\'s disclosure', () => {
  const back = { check: 'home', learn: 'learn', custody: 'custody', download: 'download' };
  for (const p of pages()) {
    for (const which of ['row', 'menu']) {
      for (const l of buttonsOf(p.html, which).links) {
        if (l.key === 'docs') {
          assert.equal(l.href, DOCS, p.name);
          continue;
        }
        const [file, anchor] = resolve(p.name, l.href).split('#');
        const to = pageOf(file);
        assert.ok(to, `${p.name}: ${l.key} leads to ${file}, which the site does not hold`);
        assert.equal(to.lang, p.lang, `${p.name}: ${l.key} leads to another language`);
        assert.equal(to.kind, back[l.key], `${p.name}: ${l.key} leads to a ${to.kind} page`);
        if (anchor) assert.ok(to.html.includes(`id="${anchor}"`), `${p.name}: ${l.key} leads to #${anchor}, which ${file} does not hold`);
        // That page marks the same button.
        assert.ok(buttonsOf(to.html, which).links.find((x) => x.key === l.key).current, `${file} does not mark ${l.key}`);
      }
    }
    // The band: to the home page of its language, at the method of the counters, inside the disclosure
    // a browser opens when it is the link's target.
    const f = figuresOf(p.html);
    if (f.kind === 'band') {
      const [file, anchor] = resolve(p.name, f.method).split('#');
      const home = pageOf(file);
      assert.deepEqual([home.kind, home.lang, anchor], ['home', p.lang, 'census-method'], p.name);
      assert.match(home.html, /<details class="census-method"><summary>[\s\S]*?<\/summary>\n<div class="census-more" id="census-method">/, p.name);
    }
  }
  // The documentation of the header is the one the download page's own button opens.
  assert.ok(pageOf('download/index.html').html.includes(`<a class="btn btn-primary" href="${DOCS}">`));
});

// ---- DERIVED ---------------------------------------------------------------------------------------

test('DERIVED: the header\'s icons are the Lucide icons of web/icons.js, drawn inline, and the site serves their licence', () => {
  const used = new Set();
  for (const p of pages()) {
    const header = p.html.match(/<header class="top">[\s\S]*?<\/header>/)[0];
    for (const svg of header.match(/<svg[\s\S]*?<\/svg>/g)) {
      const size = Number(svg.match(/ width="(\d+)"/)[1]);
      const plain = svg.replace(/ class="ic[^"]*"/, ' class="ic"');
      const name = Object.keys(LUCIDE).find((n) => iconSvg(n, size) === plain);
      assert.ok(name, `${p.name}: an icon of the header is none of icons.js: ${svg.slice(0, 120)}`);
      used.add(name);
    }
    // The one picture of the header is the kit's mark, a file of the site.
    assert.deepEqual([...header.matchAll(/<img [^>]*src="([^"]+)"/g)].map((m) => posix.basename(m[1])), ['logo.svg'], p.name);
  }
  assert.deepEqual([...used].sort(), ['arrow-up-right', 'book-open', 'download', 'graduation-cap', 'landmark', 'languages', 'menu', 'search', 'x']);
  assert.ok(FILES.has('LICENSE-Lucide.txt') && FILES.get('LICENSE-Lucide.txt').toString('utf8').includes('ISC'));
  assert.match(readFileSync(join(WEB_DIR, 'icons.js'), 'utf8'), /Lucide icons \(https:\/\/lucide\.dev, ISC license/);
});

test('DERIVED: the header, the menu and the band follow the reading direction: their styles name no left or right side, the arrows turn, Arabic and Hebrew alone run right to left', () => {
  const css = readFileSync(join(WEB_DIR, 'style.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
  const OURS = /(^|[\s,])(\.top\b|\.top-nav|\.nav-menu|\.menu-panel|\.langs|\.census-band|\.band-)/;
  const PHYSICAL = /(^|[;{\s])(left|right|margin-left|margin-right|padding-left|padding-right|border-left|border-right|border-left-[a-z]+|border-right-[a-z]+)\s*:|text-align\s*:\s*(left|right)|float\s*:\s*(left|right)/;
  let rules = 0;
  for (const m of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const [selector, body] = [m[1].trim(), m[2]];
    if (!OURS.test(selector) || selector.includes('.gh-ribbon')) continue;
    rules += 1;
    assert.ok(!PHYSICAL.test(body), `${selector} names a side: ${body.trim().slice(0, 120)}`);
  }
  assert.ok(rules > 30, `${rules} rules of the header, the menu and the band`);
  // The arrows that point along the line turn in Arabic and Hebrew; the band's colour runs from the start.
  assert.match(css, /\[dir='rtl'\] \.flip \{ transform: scaleX\(-1\); \}/);
  assert.match(css, /\[dir='rtl'\] \.census-band \{ background: linear-gradient\(270deg/);
  for (const p of pages()) {
    const dir = p.html.match(/<html lang="[a-z]{2}" dir="(rtl|ltr)">/)[1];
    assert.equal(dir, RTL.has(p.lang) ? 'rtl' : 'ltr', p.name);
    const header = p.html.match(/<header class="top">[\s\S]*?<\/header>/)[0];
    for (const svg of header.match(/<svg class="ic[^"]*"[^>]*>[\s\S]*?<\/svg>/g).filter((s) => s.includes('M7 7h10v10'))) assert.ok(svg.includes('class="ic out flip"'), `${p.name}: the arrow of Docs turns`);
    if (figuresOf(p.html).kind === 'band') assert.ok(figuresOf(p.html).section.includes('class="ic flip"'), `${p.name}: the arrow of the band turns`);
  }
});

test('DERIVED: the new words pass each language\'s check, in its own script, with no em dash and no word the kit keeps out; the block line is the start of the source sentence; Hindi groups the Indian way', () => {
  const SCRIPT = { ru: /\p{Script=Cyrillic}/u, ja: /\p{Script=Katakana}|\p{Script=Han}/u, ko: /\p{Script=Hangul}/u, zh: /\p{Script=Han}/u, ar: /\p{Script=Arabic}/u, he: /\p{Script=Hebrew}/u, hi: /\p{Script=Devanagari}/u };
  const en = load('en');
  const fresh = (d) => ({ 'header.check': d.header.check, 'header.docs': d.header.docs, 'census.at': d.census.at, 'census.method': d.census.method });
  for (const lang of LANGUAGES) {
    const d = load(lang);
    assert.deepEqual(check(lang), [], lang);
    for (const [key, text] of Object.entries(fresh(d))) {
      assert.ok(text.trim() === text && text.length > 0, `${lang} ${key}`);
      if (lang !== 'en') assert.notEqual(text, fresh(en)[key], `${lang} ${key}: translated`);
      if (SCRIPT[lang]) assert.ok(SCRIPT[lang].test(text.replace(/\{[a-z]+\}/g, '')), `${lang} ${key}: in its own script`);
      for (const re of [...FEAR, ...SAFETY, QUANTUM, ...URGENCY, TYPOGRAPHY, CLAIMS, NAMES]) assert.ok(!re.test(text), `${lang} ${key}: ${re}`);
    }
    // The band says the block as the source sentence of the counters does.
    assert.ok(d.census.source.startsWith(d.census.at), `${lang}: census.at starts census.source`);
  }
  // Each language's buttons are its own: no two languages share all four words.
  assert.equal(new Set(LANGUAGES.map((l) => Object.values(words(load(l))).join('|'))).size, LANGUAGES.length);
  // Numbers: Hindi groups by two after the thousands, Arabic writes the digits its other texts use,
  // French separates the thousands with a space that cannot break.
  assert.equal(figuresOf(pageOf('hi/index.html').html).figures[0].btc, '71,64,754');
  assert.equal(figuresOf(pageOf('hi/learn/index.html').html).figures[0].btc, '71,64,754');
  assert.ok(figuresOf(pageOf('hi/download/index.html').html).at.includes('9,75,019'));
  assert.equal(figuresOf(pageOf('ar/download/index.html').html).figures[0].btc, '7,164,754');
  assert.equal(figuresOf(pageOf('fr/index.html').html).figures[0].btc, '7\u202f164\u202f754');
  // No page of the site carries an em dash, a promise against an attacker of the future, or the
  // authors' product name.
  for (const p of pages()) {
    const text = p.html.replace(/<script[\s\S]*?<\/script>/g, '');
    assert.ok(!TYPOGRAPHY.test(text) && !CLAIMS.test(text) && !NAMES.test(withoutAllowed(text)), p.name);
  }
});
