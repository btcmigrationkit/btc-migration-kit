// Builds the address-check site (lots W1 and W3) into web/dist/: one static page per language,
// rendered from web/template.html and web/i18n/<lang>.json (English at the root, the others under
// /<lang>/), each with its canonical address, the alternates of all sixteen, its structured data and
// the texts its script needs; the learn pages, rendered from web/learn.html, web/learn.mjs's registry
// and web/i18n/learn/<lang>.json: the list of articles at /learn/ and each article at
// /learn/<slug>/, in every language (under /<lang>/ but English), with no script; the download page
// at /download/ in every language, rendered from web/learn.html and web/download.mjs's registry (the
// release it offers, its files, the pictures of the app in web/shots/, checked against their
// SHA-256), whose one script (web/download.js) puts the visitor's system first; one page for an
// address the site does not hold (404.html, in the sixteen languages); the stylesheet, the scripts,
// the logo, the fonts and the kit's WebAssembly module from wasm/pkg/ (checked against its
// manifest); a sitemap with every alternate, robots.txt, and a manifest of every file's SHA-256. The
// Content-Security-Policy of every page opens its own files and the servers of web/model.js only.
// Every page opens with the same header: the kit's mark, then Check (the address check of the home
// page), Learn (the articles), Docs (the documentation, docs.btcmigrationkit.com) and Download, the
// main action, the page the reader is on marked, then the language button; on a phone the four
// fold into a menu that opens without a script (a <details>, as the language button). Every page's
// footer links the code signing policy (CODE-SIGNING-POLICY.md, on GitHub). Under the header, every
// page shows the exposure counters of web/data/exposure-census.json (web/census.mjs), refused unless
// its levels add up to its total: on the home page the three counters, first of all; on every other
// page a band of the first one; the file is served too, at /data/exposure-census.json.
// The same sources give the same bytes: no date is read from a clock.
//
//   node web/build.mjs          writes web/dist/
//   node web/build.mjs --check  builds twice in temporary folders and compares, byte for byte

import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { iconSvg } from './icons.js';
import { LANGUAGES, RTL, load, loadLearn } from './i18n/check.mjs';
import { ARTICLES, BRAND, HOME_ARTICLES, SEPARATOR, inlineParts, parseBody, plainOf } from './learn.mjs';
import { SERVERS, serverOrigins } from './model.js';
import { checkCensus, loadCensus, renderBand, renderCensus } from './census.mjs';
import { DOCS, DOCS_ON_GITHUB, GUIDE_INSTALL, GUIDE_PUBLIC_DATA, LATEST, PROGRAMS, RELEASE, SHOTS, SUMS, appFiles, checkShots, cliFiles, linuxCommands, macosCommands, releaseUrl, verifyCommands } from './download.mjs';

export const WEB_DIR = dirname(fileURLToPath(import.meta.url));
export const KIT_DIR = join(WEB_DIR, '..');
/** Where the site is served. Canonical addresses, alternates and the sitemap name it. */
export const SITE = 'https://btcmigrationkit.com';
/** The public repository: the page links to it from its corner ribbon and its footer. */
export const REPO = 'https://github.com/btcmigrationkit/btc-migration-kit';
/** The code signing policy, CODE-SIGNING-POLICY.md at the root of the repository, as GitHub shows it
 * on main: the footer of every page links it, beside the license. */
export const SIGNING_POLICY = `${REPO}/blob/main/CODE-SIGNING-POLICY.md`;
/** The page's own files; og.png is the picture a shared link shows, touch-icon.png the mark a phone
 * puts on its home screen (both drawn by web/og.mjs). */
export const ASSETS = ['style.css', 'app.js', 'model.js', 'other-chains.js', 'esplora-facts.js', 'icons.js', 'download.js', 'logo.svg', 'og.png', 'touch-icon.png', 'LICENSE-Lucide.txt'];
export const FONTS = ['inter-latin.woff2', 'inter-latin-ext.woff2', 'LICENSE-Inter.txt'];
export const MODULE_FILES = ['bmk_wasm.js', 'bmk_wasm_bg.wasm'];
const OG_LOCALE = {
  en: 'en_US', fr: 'fr_FR', es: 'es_ES', pt: 'pt_BR', de: 'de_DE', it: 'it_IT', ru: 'ru_RU', tr: 'tr_TR',
  id: 'id_ID', vi: 'vi_VN', ja: 'ja_JP', ko: 'ko_KR', zh: 'zh_CN', ar: 'ar_AR', he: 'he_IL', hi: 'hi_IN',
};

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const escapeHtml = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
/** JSON to write inside a <script> element: no "</" can close it. */
const scriptJson = (v) => JSON.stringify(v).replace(/</g, '\\u003c');

/** The page's Content-Security-Policy. */
export function csp() {
  return [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self'",
    `connect-src 'self' ${serverOrigins().join(' ')}`,
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');
}

/** The path of a language's page under the site's root: '' for English, '<lang>/' for the others. */
export const pathOf = (lang) => (lang === 'en' ? '' : `${lang}/`);
export const urlOf = (lang) => `${SITE}/${pathOf(lang)}`;
/** The path of the list of articles (no slug) or of an article, in a language. */
export const learnPath = (lang, slug) => `${pathOf(lang)}learn/${slug ? `${slug}/` : ''}`;
export const learnUrl = (lang, slug) => `${SITE}/${learnPath(lang, slug)}`;
/** The path and the address of the download page, in a language. */
export const downloadPath = (lang) => `${pathOf(lang)}download/`;
export const downloadUrl = (lang) => `${SITE}/${downloadPath(lang)}`;
/** From a page at `path` (a folder, '' for the root) back to the root, relatively. */
const rootOf = (path) => '../'.repeat(path.split('/').filter(Boolean).length);

function lookup(dict, key) {
  const v = key.split('.').reduce((o, k) => (o == null ? undefined : o[k]), dict);
  if (typeof v !== 'string') throw new Error(`no text ${key}`);
  return v;
}

/** The version of BIP 362 the module follows, as the module itself says. */
const glue = await import(join(KIT_DIR, 'wasm', 'pkg', 'bmk_wasm.js'));
glue.initSync({ module: readFileSync(join(KIT_DIR, 'wasm', 'pkg', 'bmk_wasm_bg.wasm')) });
function bip362Version() {
  return JSON.parse(glue.kit_info()).bip362;
}

/** The kit as an organisation: its name, its site, its mark and its public repository. */
export const ORGANIZATION = { '@type': 'Organization', '@id': `${SITE}/#organization`, name: BRAND, url: `${SITE}/`, logo: `${SITE}/touch-icon.png`, sameAs: [REPO] };
const WEBSITE = { '@type': 'WebSite', '@id': `${SITE}/#website`, name: BRAND, url: `${SITE}/`, inLanguage: LANGUAGES, publisher: { '@id': ORGANIZATION['@id'] } };

function jsonLd(lang, dict) {
  const faq = [1, 2, 3, 4, 5, 6, 7].map((i) => ({
    '@type': 'Question',
    name: lookup(dict, `faq.q${i}`),
    acceptedAnswer: { '@type': 'Answer', text: lookup(dict, `faq.a${i}`) },
  }));
  return [
    {
      '@context': 'https://schema.org',
      '@type': 'WebApplication',
      name: 'BTC Migration Kit',
      url: urlOf(lang),
      description: lookup(dict, 'meta.description'),
      inLanguage: lang,
      applicationCategory: 'UtilitiesApplication',
      operatingSystem: 'Any',
      browserRequirements: 'JavaScript, WebAssembly',
      isAccessibleForFree: true,
      offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
    },
    { '@context': 'https://schema.org', '@type': 'FAQPage', inLanguage: lang, mainEntity: faq },
    { '@context': 'https://schema.org', ...ORGANIZATION },
    { '@context': 'https://schema.org', ...WEBSITE },
  ];
}

/**
 * Joins "BIP" to its number with a space that cannot break, in the text a reader sees: the body of a
 * page, outside its tags (attributes) and its scripts (page data, structured data). A card's title
 * once ended a line with "BIP" and began the next with "362"; the texts themselves keep a plain space.
 */
export function keepTogether(html) {
  const at = html.indexOf('<body');
  if (at < 0) return html;
  const parts = html.slice(at).split(/(<script[\s\S]*?<\/script>|<[^>]+>)/);
  return html.slice(0, at) + parts.map((part, i) => (i % 2 ? part : part.replace(/\bBIP (?=\d)/g, 'BIP\u00a0'))).join('');
}

/** Fills a template: {{t:key}} a text of the language, {{icon:name:size}} an icon, {{name}} a value. */
function fill(template, dict, values, where) {
  const out = template.replace(/\{\{(t|icon):([^}]+)\}\}|\{\{([a-z_0-9]+)\}\}/g, (_, kind, arg, name) => {
    if (kind === 't') return escapeHtml(lookup(dict, arg));
    if (kind === 'icon') {
      const [icon, size] = arg.split(':');
      return iconSvg(icon, Number(size));
    }
    if (!(name in values)) throw new Error(`template: no value ${name}`);
    return values[name];
  });
  if (/\{\{/.test(out)) throw new Error(`${where}: a placeholder is left`);
  return out;
}

/** The buttons of the header, in their order: what each is, its class and the icon it shows. */
export const HEADER_BUTTONS = [
  { key: 'check', cls: 'nav-check', icon: 'search' },
  { key: 'learn', cls: 'nav-learn', icon: 'graduation-cap' },
  { key: 'docs', cls: 'nav-docs', icon: 'book-open' },
  { key: 'download', cls: 'nav-dl', icon: 'download' },
];

/**
 * The header's buttons of a page, from `root`: the address check (on the home page itself, its
 * section), the articles (when the site holds them), the documentation (another site) and the
 * download page. `current` is the page the reader is on: check (the home page), learn (the list of
 * articles), article (one of them, which marks Learn as the part of the site it belongs to) or
 * download.
 */
function headerLinks(lang, dict, root, { learn = true, current = null } = {}) {
  const target = {
    check: current === 'check' ? '#check' : `${root}${pathOf(lang)}#check`,
    learn: `${root}${learnPath(lang)}`,
    docs: DOCS,
    download: `${root}${downloadPath(lang)}`,
  };
  const words = { check: dict.header.check, learn: dict.learn.nav, docs: dict.header.docs, download: dict.download.nav };
  const out = iconSvg('arrow-up-right', 13).replace('class="ic"', 'class="ic out flip"');
  return HEADER_BUTTONS.filter((b) => learn || b.key !== 'learn').map((b) => {
    const here = current === b.key ? ' aria-current="page"' : current === 'article' && b.key === 'learn' ? ' aria-current="true"' : '';
    return `<a class="${b.cls}" href="${target[b.key]}"${here}>${iconSvg(b.icon, 16)}<span>${escapeHtml(words[b.key])}</span>${b.key === 'docs' ? out : ''}</a>`;
  }).join('');
}

/** The header's buttons in a row, on a laptop (hidden on a phone). */
export function navOf(lang, dict, root, opts = {}) {
  return `<nav class="top-nav" aria-label="${escapeHtml(dict.header.nav)}">${headerLinks(lang, dict, root, opts)}</nav>`;
}

/** The same buttons folded into a menu, on a phone (hidden on a laptop): a <details>, which opens and
 * closes from the keyboard with no script, as the learn pages run none. It shares its name with the
 * language button's, so that opening one closes the other. */
export function menuOf(lang, dict, root, opts = {}) {
  const label = escapeHtml(dict.header.nav);
  return `<details class="nav-menu" name="top-menu"><summary aria-label="${label}">${iconSvg('menu', 20).replace('class="ic"', 'class="ic i-open"')}${iconSvg('x', 20).replace('class="ic"', 'class="ic i-close"')}</summary><nav class="menu-panel" aria-label="${label}">${headerLinks(lang, dict, root, opts)}</nav></details>`;
}

/** The language menu: each language's own version of the page at `pathIn(lang)`, from `root`. */
function languageMenu(lang, root, pathIn) {
  return LANGUAGES.map((l) => {
    const current = l === lang ? ' aria-current="page"' : '';
    return `<li><a href="${root}${pathIn(l)}" hreflang="${l}" lang="${l}"${current}>${escapeHtml(load(l).lang_name)}</a></li>`;
  }).join('');
}

/** The <link> alternates of a page whose address in a language is `urlIn(lang)`. */
const alternatesOf = (urlIn) =>
  [...LANGUAGES.map((l) => `<link rel="alternate" hreflang="${l}" href="${urlIn(l)}">`), `<link rel="alternate" hreflang="x-default" href="${urlIn('en')}">`].join('\n');

/** A date of the registry as a reader of the language writes it (Arabic with the digits its other
 * texts use). */
export function dateIn(lang, iso) {
  return new Intl.DateTimeFormat(lang === 'ar' ? 'ar-u-nu-latn' : lang, { dateStyle: 'long', timeZone: 'UTC' }).format(new Date(`${iso}T00:00:00Z`));
}

/** Where a target of an article's text leads, from a page whose way back to the root is `root`. */
export function resolveTarget(target, lang, root) {
  if (target === 'tool') return `${root}${pathOf(lang)}#check`;
  if (target.startsWith('tool#')) return `${root}${pathOf(lang)}${target.slice(4)}`;
  if (target.startsWith('learn:')) return `${root}${learnPath(lang, target.slice(6))}`;
  if (target === 'download') return `${root}${downloadPath(lang)}`;
  if (target.startsWith('https://')) return target;
  throw new Error(`no page for the target ${target}`);
}

/** A text of an article as HTML: its code, its bold words and its links. */
function inline(text, lang, root) {
  return inlineParts(text)
    .map((p) => {
      if (p.t === 'text') return escapeHtml(p.v);
      // A long code (an address, a command) may break anywhere on a narrow screen; a short one never.
      if (p.t === 'code') return `<code${p.v.length > 24 ? ' class="long"' : ''}>${escapeHtml(p.v)}</code>`;
      if (p.t === 'strong') return `<strong>${escapeHtml(p.v)}</strong>`;
      return `<a href="${escapeHtml(resolveTarget(p.target, lang, root))}">${inline(p.v, lang, root)}</a>`;
    })
    .join('');
}

function bodyHtml(body, lang, root) {
  return parseBody(body)
    .map((b) => {
      if (b.kind === 'h') return `<h2>${inline(b.text, lang, root)}</h2>`;
      if (b.kind === 'p') return `<p>${inline(b.text, lang, root)}</p>`;
      if (b.kind === 'pre') return `<pre><code><span class="cmd">${escapeHtml(b.text)}</span></code></pre>`;
      return `<${b.kind}>${b.items.map((i) => `<li>${inline(i, lang, root)}</li>`).join('')}</${b.kind}>`;
    })
    .join('\n')
    // Consecutive commands read as one session; each command is a line of its own, which the page
    // marks with a prompt and indents where it wraps, so that a long command never reads as two.
    .replace(/<\/code><\/pre>\n<pre><code>/g, '');
}

/** The cards of a list of articles, each leading to its page. */
function cards(lang, root, slugs, learn) {
  const arrow = iconSvg('arrow-right', 15).replace('class="ic"', 'class="ic flip"');
  return slugs
    .map((slug) => {
      const art = learn[slug];
      return `<li><a class="learn-card" href="${root}${learnPath(lang, slug)}"><b>${escapeHtml(plainOf(art.title))}</b><span>${escapeHtml(plainOf(art.description))}</span><i>${arrow}</i></a></li>`;
    })
    .join('');
}

/** The home page's last section: the articles it lists, and the way to all of them. */
function learnSection(lang, dict, learn, articles, root) {
  if (articles.length === 0) return '';
  const slugs = HOME_ARTICLES.filter((s) => articles.some((x) => x.slug === s));
  return `  <section class="sec" id="learn" aria-labelledby="learn-title">
    <div class="wrap">
      <div class="sec-head">
        <p class="eyebrow">${escapeHtml(dict.learn.home_eyebrow)}</p>
        <h2 id="learn-title">${escapeHtml(dict.learn.home_title)}</h2>
        <p>${escapeHtml(dict.learn.home_text)}</p>
      </div>
      <ul class="learn-cards">${cards(lang, root, slugs, learn)}</ul>
      <p class="learn-all"><a class="how-link" href="${root}${learnPath(lang)}">${escapeHtml(dict.learn.home_all)} ${iconSvg('arrow-right', 15).replace('class="ic"', 'class="ic flip"')}</a></p>
    </div>
  </section>
`;
}

/** One language's page. With no article (`articles` empty), the page holds no link to the learn pages. */
export function renderPage(lang, template, wasmSha256, bip362, articles = ARTICLES, census = loadCensus()) {
  const dict = load(lang);
  const root = rootOf(pathOf(lang));
  const pageData = {
    lang,
    wizard: dict.wizard,
    levels: dict.levels,
    dyn: dict.dyn,
    servers: SERVERS,
    wasm_sha256: wasmSha256,
  };
  const values = {
    lang,
    lang_code: lang.toUpperCase(),
    dir: RTL.has(lang) ? 'rtl' : 'ltr',
    csp: csp(),
    canonical: urlOf(lang),
    site: SITE,
    repo: REPO,
    signing_policy: SIGNING_POLICY,
    root,
    home: './',
    alternates: alternatesOf(urlOf),
    langs_menu: languageMenu(lang, root, pathOf),
    og_locale: OG_LOCALE[lang],
    og_alternates: LANGUAGES.filter((l) => l !== lang).map((l) => `<meta property="og:locale:alternate" content="${OG_LOCALE[l]}">`).join('\n'),
    jsonld: scriptJson(jsonLd(lang, dict)),
    page_data: scriptJson(pageData),
    bip362,
    learn_home: articles.length ? learnSection(lang, dict, loadLearn(lang), articles, root) : '',
    learn_foot: articles.length ? `    <a class="foot-learn" href="${root}${learnPath(lang)}">${escapeHtml(dict.learn.nav)}</a>\n` : '',
    nav: navOf(lang, dict, root, { learn: articles.length > 0, current: 'check' }),
    menu: menuOf(lang, dict, root, { learn: articles.length > 0, current: 'check' }),
    census: renderCensus(census, dict, lang),
    download: `${root}${downloadPath(lang)}`,
  };
  return keepTogether(fill(template, dict, values, lang));
}

/** The values every learn page shares, for a page at `path` in `lang`: its header, the band of the
 * counters that opens it (`census`), its language menu and its footer. */
function learnValues(lang, dict, path, pathIn, current, census) {
  const root = rootOf(path);
  return {
    lang,
    lang_code: lang.toUpperCase(),
    dir: RTL.has(lang) ? 'rtl' : 'ltr',
    csp: csp(),
    site: SITE,
    repo: REPO,
    signing_policy: SIGNING_POLICY,
    root,
    home: `${root}${pathOf(lang)}`,
    hub: `${root}${learnPath(lang)}`,
    download: `${root}${downloadPath(lang)}`,
    nav: navOf(lang, dict, root, { current }),
    menu: menuOf(lang, dict, root, { current }),
    figures: renderBand(census, dict, lang, `${root}${pathOf(lang)}#census-method`),
    langs_menu: languageMenu(lang, root, pathIn),
    og_locale: OG_LOCALE[lang],
    body_class: 'learn',
    head_more: '',
  };
}

const crumbs = (dict, items) =>
  `<nav class="crumbs" aria-label="${escapeHtml(dict.learn.crumbs)}"><ol>${items
    .map(([name, href]) => (href ? `<li><a href="${href}">${escapeHtml(name)}</a></li>` : `<li aria-current="page">${escapeHtml(name)}</li>`))
    .join('')}</ol></nav>`;

const breadcrumbLd = (items) => ({
  '@context': 'https://schema.org',
  '@type': 'BreadcrumbList',
  itemListElement: items.map(([name, item], i) => ({ '@type': 'ListItem', position: i + 1, name, item })),
});

/** The box that leads from a learn page to the address check. */
function toCheck(dict, href) {
  const arrow = iconSvg('arrow-right', 17).replace('class="ic"', 'class="ic flip"');
  return `<aside class="to-check"><div><h2>${escapeHtml(dict.learn.cta_title)}</h2><p>${escapeHtml(dict.learn.cta_text)}</p></div><a class="btn btn-primary" href="${href}">${escapeHtml(dict.learn.cta_button)} ${arrow}</a></aside>`;
}

const head = (canonical, urlIn) => `<link rel="canonical" href="${canonical}">\n${alternatesOf(urlIn)}`;
const ogMore = (lang, extra = '') =>
  [...LANGUAGES.filter((l) => l !== lang).map((l) => `<meta property="og:locale:alternate" content="${OG_LOCALE[l]}">`), extra].filter(Boolean).join('\n');

/** The list of articles, in one language. */
export function renderHub(lang, template, articles = ARTICLES, census = loadCensus()) {
  const dict = load(lang);
  const learn = loadLearn(lang);
  const path = learnPath(lang);
  const v = learnValues(lang, dict, path, (l) => learnPath(l), 'learn', census);
  const title = `${dict.learn.hub_title}${SEPARATOR}${BRAND}`;
  const main = `<div class="wrap learn-wrap">
${crumbs(dict, [[BRAND, v.home], [dict.learn.nav, null]])}
<div class="hub-head"><p class="eyebrow">${escapeHtml(dict.learn.nav)}</p><h1>${escapeHtml(dict.learn.hub_title)}</h1><p>${escapeHtml(dict.learn.hub_lead)}</p></div>
<ul class="learn-cards">${cards(lang, v.root, articles.map((x) => x.slug), learn)}</ul>
${toCheck(dict, `${v.home}#check`)}
</div>`;
  const ld = [
    {
      '@context': 'https://schema.org',
      '@type': 'CollectionPage',
      name: dict.learn.hub_title,
      description: dict.learn.hub_description,
      url: learnUrl(lang),
      inLanguage: lang,
      isPartOf: { '@id': WEBSITE['@id'] },
      mainEntity: {
        '@type': 'ItemList',
        itemListElement: articles.map((x, i) => ({ '@type': 'ListItem', position: i + 1, url: learnUrl(lang, x.slug), name: plainOf(learn[x.slug].title) })),
      },
    },
    breadcrumbLd([[BRAND, urlOf(lang)], [dict.learn.nav, learnUrl(lang)]]),
    { '@context': 'https://schema.org', ...WEBSITE },
  ];
  return keepTogether(fill(template, dict, {
    ...v,
    title: escapeHtml(title),
    description: escapeHtml(dict.learn.hub_description),
    head_links: head(learnUrl(lang), (l) => learnUrl(l)),
    og_type: 'website',
    og_title: escapeHtml(dict.learn.hub_title),
    og_url: `<meta property="og:url" content="${learnUrl(lang)}">`,
    og_more: ogMore(lang),
    jsonld: `<script type="application/ld+json">${scriptJson(ld)}</script>`,
    main,
  }, `${lang} learn`));
}

/** One article, in one language. */
export function renderArticle(lang, template, article, articles = ARTICLES, census = loadCensus()) {
  const dict = load(lang);
  const learn = loadLearn(lang);
  const art = learn[article.slug];
  if (!art) throw new Error(`${lang}: no text for the article ${article.slug}`);
  const path = learnPath(lang, article.slug);
  const v = learnValues(lang, dict, path, (l) => learnPath(l, article.slug), 'article', census);
  const title = plainOf(art.title);
  const url = learnUrl(lang, article.slug);
  const related = article.related.filter((r) => articles.some((x) => x.slug === r));
  const main = `<div class="wrap learn-wrap">
${crumbs(dict, [[BRAND, v.home], [dict.learn.nav, v.hub], [title, null]])}
<article class="prose">
<h1>${escapeHtml(title)}</h1>
<p class="lead">${inline(art.lead, lang, v.root)}</p>
<p class="dated">${escapeHtml(dict.learn.updated)} <time datetime="${article.modified}">${escapeHtml(dateIn(lang, article.modified))}</time></p>
${bodyHtml(art.body, lang, v.root)}
</article>
${toCheck(dict, resolveTarget(`tool#${article.tool}`, lang, v.root))}
<section class="related" aria-labelledby="related-title"><h2 id="related-title">${escapeHtml(dict.learn.related)}</h2><ul class="learn-cards">${cards(lang, v.root, related, learn)}</ul></section>
</div>`;
  const ld = [
    {
      '@context': 'https://schema.org',
      '@type': 'TechArticle',
      headline: title,
      description: plainOf(art.description),
      inLanguage: lang,
      datePublished: article.published,
      dateModified: article.modified,
      url,
      mainEntityOfPage: url,
      image: `${SITE}/og.png`,
      author: ORGANIZATION,
      publisher: ORGANIZATION,
      isPartOf: { '@type': 'WebSite', '@id': WEBSITE['@id'], name: BRAND, url: `${SITE}/` },
    },
    breadcrumbLd([[BRAND, urlOf(lang)], [dict.learn.nav, learnUrl(lang)], [title, url]]),
  ];
  return keepTogether(fill(template, dict, {
    ...v,
    title: escapeHtml(`${title}${SEPARATOR}${BRAND}`),
    description: escapeHtml(plainOf(art.description)),
    head_links: head(url, (l) => learnUrl(l, article.slug)),
    og_type: 'article',
    og_title: escapeHtml(title),
    og_url: `<meta property="og:url" content="${url}">`,
    og_more: ogMore(lang, `<meta property="article:published_time" content="${article.published}">\n<meta property="article:modified_time" content="${article.modified}">`),
    jsonld: `<script type="application/ld+json">${scriptJson(ld)}</script>`,
    main,
  }, `${lang} ${article.slug}`));
}

/** A text of the page, escaped, its {placeholders} filled with values isolated from its direction
 * (a version, a kind of file: left to right inside an Arabic or a Hebrew sentence). */
const said = (text, values = {}) => escapeHtml(text).replace(/\{([a-z]+)\}/g, (m, k) => (k in values ? `<bdi>${escapeHtml(values[k])}</bdi>` : m));
/** Commands as the learn pages show them: one per line, a prompt before each. */
const commands = (lines) => `<pre><code>${lines.map((l) => `<span class="cmd">${escapeHtml(l)}</span>`).join('')}</code></pre>`;

/**
 * The download page, in one language: what the app is and does, the files of the release for each
 * system (the visitor's put first by web/download.js), how to check them and open them the first time,
 * what a person needs, the command line, and the way to the documentation and the code.
 */
export function renderDownload(lang, template, census = loadCensus()) {
  const dict = load(lang);
  const d = dict.download;
  const path = downloadPath(lang);
  const v = learnValues(lang, dict, path, (l) => downloadPath(l), 'download', census);
  const url = downloadUrl(lang);
  const version = RELEASE.version;
  const arrow = (size) => iconSvg('arrow-right', size).replace('class="ic"', 'class="ic flip"');
  const out = (href, inner, cls = 'how-link') => `<a class="${cls}" href="${escapeHtml(href)}">${inner}</a>`;
  const systems = appFiles()
    .map((s) => {
      const gets = s.files
        .map((f) => `<li><a class="btn btn-secondary os-get" href="${releaseUrl(f.file)}">${iconSvg('download', 17)} <span>${said(d.get, { kind: f.kind })}</span></a><code class="os-file">${f.file}</code></li>`)
        .join('');
      return `<li class="os" data-os="${s.system}"><div class="os-head"><h3>${s.name}</h3><span class="yours-tag" hidden>${escapeHtml(d.yours)}</span></div><p>${escapeHtml(d[`${s.system}_text`])}</p><ul class="os-files">${gets}</ul></li>`;
    })
    .join('');
  // Each picture opens at its full size, a file of the site.
  const shots = SHOTS.map((s) => `<figure><a class="shot" href="${v.root}shots/${s.file}"><img src="${v.root}shots/${s.file}" width="${s.width}" height="${s.height}" alt="${escapeHtml(d[s.caption])}" loading="lazy" decoding="async"></a><figcaption>${escapeHtml(d[s.caption])}</figcaption></figure>`).join('');
  // {guide} in a text is the link to the guide's page on where a wallet shows its public data.
  const guide = out(GUIDE_PUBLIC_DATA, escapeHtml(d.person_1_guide));
  const list = (tag, keys, icon) => `<${tag}>${keys.map((k) => `<li>${icon ? iconSvg(icon, 16) : ''}<span>${escapeHtml(d[k]).replace('{guide}', guide)}</span></li>`).join('')}</${tag}>`;
  const cmds = verifyCommands();
  const programs = PROGRAMS.map((p) => `<li><code>${p}</code><span>${escapeHtml(d[`cli_${p === 'bmk' ? 'bmk' : p.slice(4)}`])}</span></li>`).join('');
  const archives = cliFiles()
    .map((x) => `<li><a class="btn btn-secondary btn-sm" href="${releaseUrl(x.file)}">${iconSvg('download', 15)} ${x.label}</a><code class="os-file">${x.file}</code></li>`)
    .join('');
  const main = `<div class="wrap learn-wrap dl-wrap">
${crumbs(dict, [[BRAND, v.home], [d.nav, null]])}
<div class="dl-hero">
<p class="eyebrow">${escapeHtml(d.nav)}</p>
<h1>${escapeHtml(d.h1)}</h1>
<p class="dl-lead">${escapeHtml(d.lead)}</p>
<ul class="dl-tags"><li>${iconSvg('badge-check', 15)}<span>${said(d.tag_version, { version })}</span></li><li>${iconSvg('code-xml', 15)}<span>${escapeHtml(d.tag_free)}</span></li><li>${iconSvg('monitor', 15)}<span>macOS, Windows, Linux</span></li><li>${iconSvg('languages', 15)}<span>${escapeHtml(d.tag_language)}</span></li></ul>
</div>
<section class="dl-sec" id="get" aria-labelledby="get-title">
<h2 id="get-title">${escapeHtml(d.systems_title)}</h2>
<ul class="os-list">${systems}</ul>
<p class="dl-all">${out(LATEST, `${escapeHtml(d.all_files)} ${arrow(15)}`)}</p>
<p class="move-note">${iconSvg('triangle-alert', 16)} <span>${said(d.status, { version })}</span></p>
</section>
<section class="dl-sec" id="app" aria-labelledby="app-title">
<h2 id="app-title">${escapeHtml(d.shots_title)}</h2>
<div class="shots">${shots}</div>
</section>
<section class="dl-sec" id="uses" aria-labelledby="uses-title">
<h2 id="uses-title">${escapeHtml(d.uses_title)}</h2>
<div class="uses">
<article class="use"><h3>${escapeHtml(d.person_title)}</h3><p class="in-app">${escapeHtml(d.in_app)} <b lang="en" dir="ltr">Migrate a wallet</b></p><p>${escapeHtml(d.person_for)}</p>${list('ol', ['person_1', 'person_2', 'person_3', 'person_4'])}</article>
<article class="use"><h3>${escapeHtml(d.custody_title)}</h3><p class="in-app">${escapeHtml(d.in_app)} <b lang="en" dir="ltr">Custodian mode</b></p><p>${escapeHtml(d.custody_for)}</p>${list('ul', ['custody_1', 'custody_2', 'custody_3'], 'check')}</article>
</div>
<div class="never"><h3>${escapeHtml(d.never_title)}</h3>${list('ul', ['never_1', 'never_2', 'never_3'], 'x')}</div>
</section>
<section class="dl-sec" id="need" aria-labelledby="need-title">
<h2 id="need-title">${escapeHtml(d.need_title)}</h2>
${list('ul', ['need_1', 'need_2', 'need_3', 'need_4'], 'check').replace('<ul>', '<ul class="need">')}
<aside class="first"><h3>${escapeHtml(d.first_title)}</h3><p>${escapeHtml(d.first_text)}</p></aside>
</section>
<section class="dl-sec" id="verify" aria-labelledby="verify-title">
<h2 id="verify-title">${escapeHtml(d.verify_title)}</h2>
<p>${escapeHtml(d.verify_text)}</p>
<p class="dl-sums"><a class="btn btn-secondary btn-sm sums-get" href="${releaseUrl(SUMS)}">${iconSvg('download', 15)} <span>${said(d.get, { kind: SUMS })}</span></a></p>
<div class="cmd-cards">
<div class="cmd-card"><h3>macOS</h3>${commands(cmds.macos)}</div>
<div class="cmd-card"><h3>Linux</h3>${commands(cmds.linux)}</div>
<div class="cmd-card"><h3>Windows</h3>${commands(cmds.windows)}<p>${escapeHtml(d.verify_windows)}</p></div>
</div>
<p class="dl-limit">${escapeHtml(d.verify_limit)}</p>
<h3 class="dl-h3">${escapeHtml(d.launch_title)}</h3>
<p>${escapeHtml(d.launch_text)}</p>
<div class="cmd-cards">
<div class="cmd-card"><h3>macOS</h3><p>${escapeHtml(d.launch_macos)}</p>${commands(macosCommands())}</div>
<div class="cmd-card"><h3>Windows</h3><p>${escapeHtml(d.launch_windows)}</p></div>
<div class="cmd-card"><h3>Linux</h3><p>${escapeHtml(d.launch_linux)}</p>${commands(linuxCommands())}</div>
</div>
</section>
<section class="dl-sec" id="cli" aria-labelledby="cli-title">
<h2 id="cli-title">${escapeHtml(d.cli_title)}</h2>
<p>${escapeHtml(d.cli_text)}</p>
<ul class="programs">${programs}</ul>
<ul class="archives">${archives}</ul>
<p>${escapeHtml(d.cli_source)} ${out(GUIDE_INSTALL, `${escapeHtml(d.cli_source_link)} ${arrow(14)}`)}</p>
</section>
<section class="dl-sec" id="docs" aria-labelledby="docs-title">
<h2 id="docs-title">${escapeHtml(d.docs_title)}</h2>
<p>${escapeHtml(d.docs_text)}</p>
<ul class="doc-links"><li>${out(DOCS, `${iconSvg('book-open', 17)} ${escapeHtml(d.docs_link)}`, 'btn btn-primary')}</li><li>${out(DOCS_ON_GITHUB, `${iconSvg('book-open', 17)} ${escapeHtml(d.docs_github)}`, 'btn btn-secondary')}</li><li>${out(REPO, `${iconSvg('github', 17)} ${escapeHtml(dict.header.github)}`, 'btn btn-secondary')}</li><li>${out(LATEST, `${iconSvg('file-text', 17)} ${escapeHtml(d.notes_link)}`, 'btn btn-secondary')}</li></ul>
</section>
${toCheck(dict, `${v.home}#check`)}
</div>`;
  const ld = [
    {
      '@context': 'https://schema.org',
      '@type': 'SoftwareApplication',
      name: BRAND,
      description: d.description,
      url,
      inLanguage: lang,
      applicationCategory: 'UtilitiesApplication',
      operatingSystem: 'macOS, Windows, Linux',
      softwareVersion: version,
      downloadUrl: LATEST,
      releaseNotes: LATEST,
      isAccessibleForFree: true,
      offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
      screenshot: SHOTS.map((s) => `${SITE}/shots/${s.file}`),
      author: ORGANIZATION,
      publisher: ORGANIZATION,
    },
    breadcrumbLd([[BRAND, urlOf(lang)], [d.nav, url]]),
  ];
  return keepTogether(fill(template, dict, {
    ...v,
    title: escapeHtml(`${d.title}${SEPARATOR}${BRAND}`),
    description: escapeHtml(d.description),
    head_links: head(url, (l) => downloadUrl(l)),
    og_type: 'website',
    og_title: escapeHtml(d.title),
    og_url: `<meta property="og:url" content="${url}">`,
    og_more: ogMore(lang),
    jsonld: `<script type="application/ld+json">${scriptJson(ld)}</script>`,
    head_more: `\n<script type="module" src="${v.root}download.js"></script>`,
    body_class: 'learn download',
    main,
  }, `${lang} download`));
}

/** The page served for an address the site does not hold, at any depth: every link starts at the
 * root, and it says, in the sixteen languages, where the address check and the articles are. */
export function renderNotFound(template, census = loadCensus()) {
  const dict = load('en');
  const rows = LANGUAGES.map((l) => {
    const d = load(l);
    return `<li lang="${l}" dir="${RTL.has(l) ? 'rtl' : 'ltr'}"><b>${escapeHtml(d.learn.notfound_title)}</b><span>${escapeHtml(d.learn.notfound_text)}</span><a href="/${pathOf(l)}#check">${escapeHtml(d.learn.notfound_tool)}</a><a href="/${learnPath(l)}">${escapeHtml(d.learn.nav)}</a></li>`;
  }).join('\n');
  const main = `<div class="wrap learn-wrap">
<div class="hub-head"><h1>${escapeHtml(dict.learn.notfound_title)}</h1><p>${escapeHtml(dict.learn.notfound_text)}</p></div>
<ul class="nf-list">
${rows}
</ul>
</div>`;
  return keepTogether(fill(template, dict, {
    lang: 'en',
    lang_code: 'EN',
    dir: 'ltr',
    csp: csp(),
    site: SITE,
    repo: REPO,
    signing_policy: SIGNING_POLICY,
    root: '/',
    home: '/',
    hub: `/${learnPath('en')}`,
    download: `/${downloadPath('en')}`,
    nav: navOf('en', dict, '/'),
    menu: menuOf('en', dict, '/'),
    figures: renderBand(census, dict, 'en', '/#census-method'),
    body_class: 'learn',
    head_more: '',
    langs_menu: languageMenu('en', '/', pathOf),
    og_locale: OG_LOCALE.en,
    title: escapeHtml(`${dict.learn.notfound_title}${SEPARATOR}${BRAND}`),
    description: escapeHtml(dict.meta.description),
    head_links: '<meta name="robots" content="noindex">',
    og_type: 'website',
    og_title: escapeHtml(dict.learn.notfound_title),
    og_url: '',
    og_more: '',
    jsonld: '',
    main,
  }, '404'));
}

/** Every page of the sitemap, in every language: its address in each language and, for the learn
 * pages, the date it was last changed (from the registry). */
export function sitemapPages(articles = ARTICLES) {
  const latest = articles.map((x) => x.modified).sort().at(-1);
  return [
    { urlIn: urlOf, lastmod: null },
    ...(articles.length ? [{ urlIn: (l) => learnUrl(l), lastmod: latest }] : []),
    ...articles.map((x) => ({ urlIn: (l) => learnUrl(l, x.slug), lastmod: x.modified })),
    { urlIn: downloadUrl, lastmod: RELEASE.date },
  ];
}

export function sitemap(articles = ARTICLES) {
  const urls = sitemapPages(articles).flatMap(({ urlIn, lastmod }) => {
    const alternates = [...LANGUAGES.map((l) => `    <xhtml:link rel="alternate" hreflang="${l}" href="${urlIn(l)}"/>`), `    <xhtml:link rel="alternate" hreflang="x-default" href="${urlIn('en')}"/>`].join('\n');
    return LANGUAGES.map((l) => `  <url>\n    <loc>${urlIn(l)}</loc>\n${lastmod ? `    <lastmod>${lastmod}</lastmod>\n` : ''}${alternates}\n  </url>`);
  });
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${urls.join('\n')}\n</urlset>\n`;
}

/** Builds the site into `out` (created) and returns its manifest. `census` is the counters' data
 * (web/data/exposure-census.json by default); the build stops on one whose levels do not add up. */
export function build(out, { census = loadCensus() } = {}) {
  mkdirSync(join(out, 'pkg'), { recursive: true });
  mkdirSync(join(out, 'fonts'), { recursive: true });
  const moduleManifest = JSON.parse(readFileSync(join(KIT_DIR, 'wasm', 'pkg', 'manifest.json'), 'utf8'));
  for (const name of MODULE_FILES) {
    const bytes = readFileSync(join(KIT_DIR, 'wasm', 'pkg', name));
    const listed = moduleManifest.artifacts.find((a) => a.file === name);
    if (!listed || listed.sha256 !== sha256(bytes)) {
      throw new Error(`wasm/pkg/${name} is not the artifact its manifest hashes: run node wasm/build.mjs`);
    }
    cpSync(join(KIT_DIR, 'wasm', 'pkg', name), join(out, 'pkg', name));
  }
  const wasmSha256 = sha256(readFileSync(join(out, 'pkg', 'bmk_wasm_bg.wasm')));
  const shotFaults = checkShots();
  if (shotFaults.length) throw new Error(shotFaults.join('; '));
  const censusFaults = checkCensus(census);
  if (censusFaults.length) throw new Error(censusFaults.join('; '));
  mkdirSync(join(out, 'data'), { recursive: true });
  writeFileSync(join(out, 'data', 'exposure-census.json'), `${JSON.stringify(census, null, 2)}\n`);
  mkdirSync(join(out, 'shots'), { recursive: true });
  for (const s of SHOTS) cpSync(join(WEB_DIR, 'shots', s.file), join(out, 'shots', s.file));
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  const bip362 = bip362Version();
  const learnTemplate = readFileSync(join(WEB_DIR, 'learn.html'), 'utf8');
  const write = (path, html) => {
    mkdirSync(join(out, path), { recursive: true });
    writeFileSync(join(out, path, 'index.html'), html);
  };
  for (const lang of LANGUAGES) {
    write(pathOf(lang), renderPage(lang, template, wasmSha256, bip362, ARTICLES, census));
    write(learnPath(lang), renderHub(lang, learnTemplate, ARTICLES, census));
    for (const article of ARTICLES) write(learnPath(lang, article.slug), renderArticle(lang, learnTemplate, article, ARTICLES, census));
    write(downloadPath(lang), renderDownload(lang, learnTemplate, census));
  }
  writeFileSync(join(out, '404.html'), renderNotFound(learnTemplate, census));
  for (const name of ASSETS) cpSync(join(WEB_DIR, name), join(out, name));
  for (const name of FONTS) cpSync(join(WEB_DIR, 'fonts', name), join(out, 'fonts', name));
  writeFileSync(join(out, 'sitemap.xml'), sitemap());
  writeFileSync(join(out, 'robots.txt'), `User-agent: *\nAllow: /\nSitemap: ${SITE}/sitemap.xml\n`);
  const files = [...tree(out)].sort(([a], [b]) => (a < b ? -1 : 1)).map(([path, bytes]) => ({ path, bytes: bytes.length, sha256: sha256(bytes) }));
  const manifest = { schema: 1, site: SITE, csp: csp(), files };
  writeFileSync(join(out, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

/** Every file under `dir`, relative path to bytes. */
export function tree(dir, base = dir, acc = new Map()) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) tree(p, base, acc);
    else acc.set(p.slice(base.length + 1), readFileSync(p));
  }
  return acc;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.includes('--check')) {
    const a = join(mkdtempSync(join(tmpdir(), 'bmk-web-')), 'dist');
    const b = join(mkdtempSync(join(tmpdir(), 'bmk-web-')), 'dist');
    build(a);
    build(b);
    const [ta, tb] = [tree(a), tree(b)];
    const differ = [...new Set([...ta.keys(), ...tb.keys()])].filter((k) => !ta.get(k)?.equals(tb.get(k) ?? Buffer.alloc(0)));
    rmSync(dirname(a), { recursive: true, force: true });
    rmSync(dirname(b), { recursive: true, force: true });
    if (differ.length) {
      console.error(`web: two builds differ in ${differ.join(', ')}`);
      process.exit(1);
    }
    console.log(`web: two builds are identical (${ta.size} files)`);
  } else {
    const out = join(WEB_DIR, 'dist');
    rmSync(out, { recursive: true, force: true });
    const m = build(out);
    console.log(`web: ${m.files.length} files in web/dist`);
  }
}
