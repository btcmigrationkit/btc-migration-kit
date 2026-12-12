// Builds the address-check site (lots W1 and W3) into web/dist/: one static page per language,
// rendered from web/template.html and web/i18n/<lang>.json (English at the root, the others under
// /<lang>/), each with its canonical address, the alternates of all sixteen, its structured data and
// the texts its script needs; the learn pages, rendered from web/learn.html, web/learn.mjs's registry
// and web/i18n/learn/<lang>.json: the list of articles at /learn/ and each article at
// /learn/<slug>/, in every language (under /<lang>/ but English), with no script; one page for an
// address the site does not hold (404.html, in the sixteen languages); the stylesheet, the scripts,
// the logo, the fonts and the kit's WebAssembly module from wasm/pkg/ (checked against its
// manifest); a sitemap with every alternate, robots.txt, and a manifest of every file's SHA-256. The
// Content-Security-Policy of every page opens its own files and the servers of web/model.js only.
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

export const WEB_DIR = dirname(fileURLToPath(import.meta.url));
export const KIT_DIR = join(WEB_DIR, '..');
/** Where the site is served. Canonical addresses, alternates and the sitemap name it. */
export const SITE = 'https://btcmigrationkit.com';
/** The public repository: the page links to it from its corner ribbon and its footer. */
export const REPO = 'https://github.com/btcmigrationkit/btc-migration-kit';
/** The page's own files; og.png is the picture a shared link shows, touch-icon.png the mark a phone
 * puts on its home screen (both drawn by web/og.mjs). */
export const ASSETS = ['style.css', 'app.js', 'model.js', 'other-chains.js', 'esplora-facts.js', 'icons.js', 'logo.svg', 'og.png', 'touch-icon.png', 'LICENSE-Lucide.txt'];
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
export function renderPage(lang, template, wasmSha256, bip362, articles = ARTICLES) {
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
  };
  return keepTogether(fill(template, dict, values, lang));
}

/** The values every learn page shares, for a page at `path` in `lang`. */
function learnValues(lang, dict, path, pathIn) {
  const root = rootOf(path);
  return {
    lang,
    lang_code: lang.toUpperCase(),
    dir: RTL.has(lang) ? 'rtl' : 'ltr',
    csp: csp(),
    site: SITE,
    repo: REPO,
    root,
    home: `${root}${pathOf(lang)}`,
    hub: `${root}${learnPath(lang)}`,
    langs_menu: languageMenu(lang, root, pathIn),
    og_locale: OG_LOCALE[lang],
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
export function renderHub(lang, template, articles = ARTICLES) {
  const dict = load(lang);
  const learn = loadLearn(lang);
  const path = learnPath(lang);
  const v = learnValues(lang, dict, path, (l) => learnPath(l));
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
export function renderArticle(lang, template, article, articles = ARTICLES) {
  const dict = load(lang);
  const learn = loadLearn(lang);
  const art = learn[article.slug];
  if (!art) throw new Error(`${lang}: no text for the article ${article.slug}`);
  const path = learnPath(lang, article.slug);
  const v = learnValues(lang, dict, path, (l) => learnPath(l, article.slug));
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

/** The page served for an address the site does not hold, at any depth: every link starts at the
 * root, and it says, in the sixteen languages, where the address check and the articles are. */
export function renderNotFound(template) {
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
    root: '/',
    home: '/',
    hub: `/${learnPath('en')}`,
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
  ];
}

export function sitemap(articles = ARTICLES) {
  const urls = sitemapPages(articles).flatMap(({ urlIn, lastmod }) => {
    const alternates = [...LANGUAGES.map((l) => `    <xhtml:link rel="alternate" hreflang="${l}" href="${urlIn(l)}"/>`), `    <xhtml:link rel="alternate" hreflang="x-default" href="${urlIn('en')}"/>`].join('\n');
    return LANGUAGES.map((l) => `  <url>\n    <loc>${urlIn(l)}</loc>\n${lastmod ? `    <lastmod>${lastmod}</lastmod>\n` : ''}${alternates}\n  </url>`);
  });
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${urls.join('\n')}\n</urlset>\n`;
}

/** Builds the site into `out` (created) and returns its manifest. */
export function build(out) {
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
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  const bip362 = bip362Version();
  const learnTemplate = readFileSync(join(WEB_DIR, 'learn.html'), 'utf8');
  const write = (path, html) => {
    mkdirSync(join(out, path), { recursive: true });
    writeFileSync(join(out, path, 'index.html'), html);
  };
  for (const lang of LANGUAGES) {
    write(pathOf(lang), renderPage(lang, template, wasmSha256, bip362));
    write(learnPath(lang), renderHub(lang, learnTemplate));
    for (const article of ARTICLES) write(learnPath(lang, article.slug), renderArticle(lang, learnTemplate, article));
  }
  writeFileSync(join(out, '404.html'), renderNotFound(learnTemplate));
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
