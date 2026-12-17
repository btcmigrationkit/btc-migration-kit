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
// its levels add up to its total: every page opens with a band of the first one (the home page since
// 2026-12-15, so that its hero and the presentation video fit the first screen), and the home page
// shows the three counters under the address check; the file is served too, at
// /data/exposure-census.json.
// The page for custodians (/custodians/, in every language), rendered from web/learn.html,
// web/custody.mjs's registry (its figures read from the repository, its links, its pictures in
// web/shots/) and the texts `custody` of each language: the header leads to it, beside Download, and
// the home page names it under its counters. Under every page's footer, one line says who makes the
// kit (web/authors.mjs), linked to the authors' site.
// The page on BIP 362 (/bip-362/, in every language), rendered from web/learn.html, web/bip362.mjs's
// registry (the BIP's script vectors as sample buttons, the table of output types with the levels the
// module gives them) and the texts `bip` of each language: one address or scriptPubKey classified in
// the browser (web/bip362.js, web/bip362-model.js) by the page module of wasm/pkg-page/ (the module
// of wasm/pkg/ with the export classify_script, checked against its own manifest, served under
// pkg/page/). Every footer, the home page's section on the levels and the article that explains the
// BIP link it.
// The home page's presentation video (VIDEO, YOUTUBE_ID: in English with captions, played by YouTube):
// its picture, the site's own, under the hero's text, opens it in a modal window (web/video.js) whose
// player is created on the click only; its VideoObject is in the home page's structured data and in
// the sitemap.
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
import { SERVERS, fill as filled, serverOrigins } from './model.js';
import { checkCensus, figures, loadCensus, renderBand, renderCensus } from './census.mjs';
import { AUTHORS, footerLine } from './authors.mjs';
import { ATTESTATION_COMMAND, AUDIT3, AUDIT_DATE, AUDITS, BIP362_REVIEW, CLI_LINES, CONTACT, CUSTODY_DATE, CUSTODY_SHOTS, LINKS, MAILTO, MAINNET_MATRIX, MAINNET_PROOF, STEPS, TEAM, TESTNET4, kitFacts } from './custody.mjs';
import { BIP_DATE, BIP_PULL, SAMPLES, scriptVectors, tableRows } from './bip362.mjs';
import { DOCS, DOCS_ON_GITHUB, GUIDE_INSTALL, GUIDE_PUBLIC_DATA, KEYS, LATEST, MINISIGN_COMMAND, PROGRAMS, RELEASE, SHOTS, SIGNATURES, SUMS, appFiles, checkShots, cliFiles, linuxCommands, macosCommands, releaseUrl, verifyCommands } from './download.mjs';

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
/** The key of IndexNow, the protocol that lets a site tell Bing and the other engines that take it which of its
 * pages are new: the file `<key>.txt` at the root holds the key, and the engine reads it to know the site is the
 * sender's. A key is public by design (web/indexnow.test.mjs). */
export const INDEXNOW_KEY = 'ecf6753450a05c9df4d8525f7096a027';
export const ASSETS = [`${INDEXNOW_KEY}.txt`, 'style.css', 'app.js', 'model.js', 'other-chains.js', 'esplora-facts.js', 'icons.js', 'download.js', 'bip362.js', 'bip362-model.js', 'lang-offer.js', 'video.js', 'logo.svg', 'og.png', 'touch-icon.png', 'LICENSE-Lucide.txt'];

/**
 * The presentation video of the home page (2026-12-15), in English with English captions, played by
 * YouTube (YOUTUBE_ID) so that a play on the site counts as one there. The home page shows the
 * site's own picture of it under the hero's text, a link to its page on YouTube; web/video.js opens
 * a modal window instead and only then creates YouTube's player in it (youtube-nocookie.com), removed
 * again when the window closes: before the click the page asks YouTube for nothing. Its structured data
 * (a VideoObject) and the sitemap describe it to search engines, with the site's poster.
 */
export const VIDEO = {
  dir: 'video',
  poster: 'btc-migration-kit-en.jpg',
  thumb: 'btc-migration-kit-en-thumb.jpg',
  seconds: 83,
  duration: 'PT1M23S',
  uploadDate: '2026-12-15',
  // The poster and the thumbnail are one frame of the opening scene (0 to 7.13 s), taken once the
  // counters have stopped: they count up and reach their final values only around 6.3 s (at 5.5 s the
  // share reads 33.99%). The frame at `at` shows the figures below, which are the census's own
  // (web/data/exposure-census.json, the first counter of the home page); web/video.test.mjs holds them
  // there. Taken with: ffmpeg -ss 6.9 -i presentation-en.mp4 -frames:v 1 -vf scale=1280:720 -q:v 3
  // (768:432 for the thumbnail).
  posterFrame: { at: 6.9, sceneEnd: 7.13, settled: 6.3, btc: '7,164,754', share: '35.63%', height: '975,019' },
  name: 'BTC Migration Kit in 80 seconds: public key exposure, BIP 362, BIP 360 (P2MR) and BIP 361',
  description: 'More than seven million bitcoin already have their public key visible on chain, and a Taproot address shows it from its very first payment. '
    + 'BTC Migration Kit is an open-source tool that classifies each of your addresses under BIP 362, prepares the move of exposed coins to fresh addresses, then checks on chain that everything arrived. '
    + 'You do not have to wait for BIP 360 (P2MR, Pay-to-Merkle-Root) or BIP 361 to do the part that is up to you: you sign with the device you already use, by file or QR code, and the tool never touches your private keys.',
};
/** The video's pictures, in web/video/, served under /video/. */
export const VIDEO_FILES = [VIDEO.poster, VIDEO.thumb];
/** A file of the video, at its absolute address. */
export const videoUrl = (file) => `${SITE}/${VIDEO.dir}/${file}`;
/**
 * The video on YouTube: its id, or '' for none. Set, the home page shows the video, its VideoObject
 * and the sitemap name its player and its page there, and the CSP lets the player's frame in (and
 * nothing else of YouTube); empty, the home page is the page without the video.
 */
export const YOUTUBE_ID = 'xyFzRDFJbBQ';
/** What YouTube takes as a video id: eleven letters, digits, hyphens or underscores. */
export const YOUTUBE_ID_FORMAT = /^[A-Za-z0-9_-]{11}$/;
/** The origin of YouTube's player that keeps no cookie until the video plays: the one frame the CSP
 * allows. */
export const YOUTUBE_PLAYER = 'https://www.youtube-nocookie.com';
/**
 * The addresses of a video on YouTube, or null for no id: its embed address (for the structured data
 * and the sitemap), its page, and the player the window creates on the click (playing at once, no
 * other video suggested at the end, the captions on, YouTube's words in the page's language). An id
 * YouTube would refuse stops the build.
 */
export function youtubeOf(id, lang = 'en') {
  if (!id) return null;
  if (!YOUTUBE_ID_FORMAT.test(id)) throw new Error(`YOUTUBE_ID ${JSON.stringify(id)} is not a YouTube video id`);
  return {
    embed: `https://www.youtube.com/embed/${id}`,
    watch: `https://www.youtube.com/watch?v=${id}`,
    player: `${YOUTUBE_PLAYER}/embed/${id}?autoplay=1&rel=0&cc_load_policy=1&hl=${lang}`,
  };
}

/** The home page's VideoObject (null without a video): the site's poster, YouTube's player and page. */
export function videoLd(youtubeId = YOUTUBE_ID) {
  const yt = youtubeOf(youtubeId);
  if (!yt) return null;
  return {
    '@context': 'https://schema.org',
    '@type': 'VideoObject',
    '@id': `${SITE}/#video`,
    name: VIDEO.name,
    description: VIDEO.description,
    thumbnailUrl: [videoUrl(VIDEO.poster)],
    uploadDate: VIDEO.uploadDate,
    duration: VIDEO.duration,
    embedUrl: yt.embed,
    url: yt.watch,
    inLanguage: 'en',
    publisher: { '@id': `${SITE}/#organization` },
  };
}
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

/** The page's Content-Security-Policy: with a video on YouTube (`youtubeId`), the frame of its player,
 * from YOUTUBE_PLAYER only. */
export function csp(youtubeId = YOUTUBE_ID) {
  return [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self'",
    ...(youtubeOf(youtubeId) ? [`frame-src ${YOUTUBE_PLAYER}`] : []),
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
/** The path and the address of the page for custodians, in a language. */
export const custodyPath = (lang) => `${pathOf(lang)}custodians/`;
export const custodyUrl = (lang) => `${SITE}/${custodyPath(lang)}`;
/** The path and the address of the page on BIP 362, in a language. */
export const bipPath = (lang) => `${pathOf(lang)}bip-362/`;
export const bipUrl = (lang) => `${SITE}/${bipPath(lang)}`;
/** From a page at `path` (a folder, '' for the root) back to the root, relatively. */
const rootOf = (path) => '../'.repeat(path.split('/').filter(Boolean).length);

/**
 * The link from a page back to its language's home page, written from the root (`../fr/`, not `./`): the
 * same file is also served at the address without the closing slash (see `bareAliasOf`), where `./` would
 * lead to the English home page and `../fr/` still leads to the French one. The English home page, at the
 * root, links to itself as `./`: an empty link would not read as one.
 */
export function homeLinkOf(lang, root) {
  const homeFromRoot = `${root}${pathOf(lang)}`;
  if (homeFromRoot === '') {
    return './';
  }
  return homeFromRoot;
}

/**
 * The file that serves a page's folder at its address without the closing slash: `fr/` gives `fr.html`,
 * served by GitHub Pages at `/fr` with the page itself where the folder alone answers with a redirect to
 * `/fr/`. A visitor who arrives from outside on `/fr` (a link typed or pasted without its slash) then
 * reads the page at once: the redirect was what a browser's protection (Norton, on 2026-12-17) took as
 * the mark of a malicious site. The root has no such address: null for it.
 */
export function bareAliasOf(path) {
  const folder = path.replace(/\/+$/, '');
  if (folder === '') {
    return null;
  }
  return `${folder}.html`;
}

/** The name of the page GitHub Pages serves for an address it has no file for. */
export const NOT_FOUND_PAGE = '404.html';
const FOLDER_INDEX = 'index.html';

/**
 * Whether a file of the built site is a page of its own: a folder's index or the 404 page. The copy
 * that serves a folder at its address without the slash (`bareAliasOf`) is not: it is that folder's
 * page again, and a check of every page reads each page once.
 */
export function isPageFile(path) {
  if (path === NOT_FOUND_PAGE || path === FOLDER_INDEX) {
    return true;
  }
  return path.endsWith(`/${FOLDER_INDEX}`);
}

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

/** The page module of the /bip-362/ page (wasm/pkg-page/): classify_script, for the table it shows. */
const PAGE_PKG = join(KIT_DIR, 'wasm', 'pkg-page');
const pageGlue = await import(join(PAGE_PKG, 'bmk_wasm.js'));
pageGlue.initSync({ module: readFileSync(join(PAGE_PKG, 'bmk_wasm_bg.wasm')) });
const pageWasmSha256 = () => sha256(readFileSync(join(PAGE_PKG, 'bmk_wasm_bg.wasm')));

/** The other spellings of the kit's name a search engine should take for the same name: the name
 * written as one word, as in the domain, and the domain itself. The structured data gives them as
 * alternateName beside BRAND, so that "BTC Migration Kit" and "btcmigrationkit" name one thing. */
export const ALTERNATE_NAMES = ['btcmigrationkit', 'btcmigrationkit.com'];
/** The GitHub organisation that holds the kit's public repositories. */
export const GITHUB_ORG = 'https://github.com/btcmigrationkit';
/** The pages elsewhere that are the kit's own and name it: its GitHub organisation and repository,
 * its first crate on crates.io and its module on npm. Each links back to the site. */
export const SAME_AS = [GITHUB_ORG, REPO, 'https://crates.io/crates/bmk-core', 'https://www.npmjs.com/package/@btcmigrationkit/wasm'];
/** The kit as an organisation: its name and its other spellings, its site, its mark and its pages elsewhere. */
export const ORGANIZATION = { '@type': 'Organization', '@id': `${SITE}/#organization`, name: BRAND, alternateName: ALTERNATE_NAMES, url: `${SITE}/`, logo: `${SITE}/touch-icon.png`, sameAs: SAME_AS };
/** The site: the name a search engine shows for it (BRAND) and its other spellings. */
export const WEBSITE = { '@type': 'WebSite', '@id': `${SITE}/#website`, name: BRAND, alternateName: ALTERNATE_NAMES, url: `${SITE}/`, inLanguage: LANGUAGES, publisher: { '@id': ORGANIZATION['@id'] } };

/** Where a page of SAME_AS may live: the hosts of the kit's own pages elsewhere. */
export const SAME_AS_HOSTS = ['github.com', 'crates.io', 'www.npmjs.com'];

/**
 * Holds the structured data of a page to the kit's name: every WebSite, Organization and
 * WebApplication it holds names the kit BRAND, written so, with its other spellings, and an
 * Organization points only to the kit's own pages elsewhere (SAME_AS_HOSTS, over https). Throws,
 * naming the entry and what is wrong, so that the build stops before a page names the kit otherwise.
 */
export function checkBrandLd(entries) {
  const named = entries.filter((e) => ['WebSite', 'Organization', 'WebApplication'].includes(e?.['@type']));
  if (!named.some((e) => e['@type'] === 'WebSite') || !named.some((e) => e['@type'] === 'Organization')) {
    throw new Error('structured data: the page names no WebSite or no Organization');
  }
  for (const e of named) {
    const what = `structured data: ${e['@type']}`;
    if (e.name !== BRAND) throw new Error(`${what}: name ${JSON.stringify(e.name)}, not ${JSON.stringify(BRAND)}`);
    if (JSON.stringify(e.alternateName) !== JSON.stringify(ALTERNATE_NAMES)) throw new Error(`${what}: alternateName ${JSON.stringify(e.alternateName)}, not ${JSON.stringify(ALTERNATE_NAMES)}`);
    if (e['@type'] !== 'Organization') continue;
    if (!Array.isArray(e.sameAs) || e.sameAs.length === 0) throw new Error(`${what}: no sameAs`);
    for (const link of e.sameAs) {
      let url;
      try {
        url = new URL(link);
      } catch {
        throw new Error(`${what}: sameAs ${JSON.stringify(link)} is not an address`);
      }
      if (url.protocol !== 'https:' || !SAME_AS_HOSTS.includes(url.host)) throw new Error(`${what}: sameAs ${link} is not one of the kit's own pages`);
    }
  }
  return entries;
}

function jsonLd(lang, dict, youtubeId = YOUTUBE_ID) {
  const faq = [1, 2, 3, 4, 5, 6, 7].map((i) => ({
    '@type': 'Question',
    name: lookup(dict, `faq.q${i}`),
    acceptedAnswer: { '@type': 'Answer', text: lookup(dict, `faq.a${i}`) },
  }));
  return checkBrandLd([
    {
      '@context': 'https://schema.org',
      '@type': 'WebApplication',
      name: BRAND,
      alternateName: ALTERNATE_NAMES,
      url: urlOf(lang),
      description: lookup(dict, 'meta.description'),
      inLanguage: lang,
      applicationCategory: 'UtilitiesApplication',
      operatingSystem: 'Any',
      browserRequirements: 'JavaScript, WebAssembly',
      isAccessibleForFree: true,
      offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
      publisher: { '@id': ORGANIZATION['@id'] },
    },
    { '@context': 'https://schema.org', '@type': 'FAQPage', inLanguage: lang, mainEntity: faq },
    { '@context': 'https://schema.org', ...ORGANIZATION },
    { '@context': 'https://schema.org', ...WEBSITE },
    ...(youtubeOf(youtubeId) ? [videoLd(youtubeId)] : []),
  ]);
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
  { key: 'custody', cls: 'nav-custody', icon: 'landmark' },
  { key: 'download', cls: 'nav-dl', icon: 'download' },
];

/**
 * The header's buttons of a page, from `root`: the address check (on the home page itself, its
 * section), the articles (when the site holds them), the documentation (another site), the page
 * for custodians and the download page. `current` is the page the reader is on: check (the home
 * page), learn (the list of articles), article (one of them, which marks Learn as the part of the
 * site it belongs to), custody or download.
 */
function headerLinks(lang, dict, root, { learn = true, current = null } = {}) {
  const target = {
    check: current === 'check' ? '#check' : `${root}${pathOf(lang)}#check`,
    learn: `${root}${learnPath(lang)}`,
    docs: DOCS,
    custody: `${root}${custodyPath(lang)}`,
    download: `${root}${downloadPath(lang)}`,
  };
  const words = { check: dict.header.check, learn: dict.learn.nav, docs: dict.header.docs, custody: dict.custody.nav, download: dict.download.nav };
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
  if (target === 'bip362') return `${root}${bipPath(lang)}`;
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

/** Under the home page's counters: the way to the page for custodians. */
function custodyCall(lang, dict, root) {
  const arrow = iconSvg('arrow-right', 15).replace('class="ic"', 'class="ic flip"');
  return `<p class="cu-call"><span class="cu-call-ic">${iconSvg('landmark', 17)}</span><span class="cu-call-text">${escapeHtml(dict.custody.home_text)}</span><a class="how-link cu-call-link" href="${root}${custodyPath(lang)}">${escapeHtml(dict.custody.nav)} ${arrow}</a></p>`;
}

/**
 * The home page's video, under the hero's text (empty without one): its picture, the site's own, and
 * its words, a link to its page on YouTube; the modal window web/video.js opens instead, which holds
 * no player until the click (`data-player`, the address of the frame it then creates) and a plain link
 * to the page on YouTube.
 */
function videoBlock(lang, dict, root, youtubeId) {
  const yt = youtubeOf(youtubeId, lang);
  if (!yt) return '';
  const e = escapeHtml;
  const v = dict.video;
  const out = iconSvg('arrow-up-right', 14).replace('class="ic"', 'class="ic flip"');
  return `      <a class="video-open" id="video-open" href="${e(yt.watch)}" aria-haspopup="dialog" aria-controls="video-dialog">
        <span class="video-thumb"><img src="${root}${VIDEO.dir}/${VIDEO.thumb}" srcset="${root}${VIDEO.dir}/${VIDEO.thumb} 768w, ${root}${VIDEO.dir}/${VIDEO.poster} 1280w" sizes="(min-width: 1024px) 480px, calc(100vw - 36px)" width="768" height="432" alt="" fetchpriority="high"><span class="video-play">${iconSvg('play', 30)}</span></span>
        <span class="video-words"><b>${e(v.watch)}</b><span>${e(v.note)}</span><small>${e(v.from)}</small></span>
      </a>
      <dialog class="video-dialog" id="video-dialog" aria-labelledby="video-title" aria-modal="true" data-player="${e(yt.player)}" data-title="${e(v.title)}">
        <div class="video-panel">
          <div class="video-head"><h2 id="video-title">${e(v.title)}</h2><button type="button" class="video-close" aria-label="${e(v.close)}">${iconSvg('x', 20)}</button></div>
          <div class="video-frame"></div>
          <p class="video-more"><a class="how-link video-yt" href="${e(yt.watch)}">${e(v.youtube)} ${out}</a></p>
        </div>
      </dialog>
`;
}

/** The home page's head, for a shared link: the video's player on YouTube (empty without one). */
function videoOg(youtubeId) {
  const yt = youtubeOf(youtubeId);
  if (!yt) return '';
  return [`<meta property="og:video" content="${yt.embed}">`, `<meta property="og:video:secure_url" content="${yt.embed}">`, '<meta property="og:video:type" content="text/html">',
    '<meta property="og:video:width" content="1280">', '<meta property="og:video:height" content="720">', ''].join('\n');
}

/** One language's page. With no article (`articles` empty), the page holds no link to the learn pages.
 * `youtubeId` is YOUTUBE_ID unless a test gives another. */
export function renderPage(lang, template, wasmSha256, bip362, articles = ARTICLES, census = loadCensus(), youtubeId = YOUTUBE_ID) {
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
    csp: csp(youtubeId),
    canonical: urlOf(lang),
    site: SITE,
    repo: REPO,
    signing_policy: SIGNING_POLICY,
    root,
    home: homeLinkOf(lang, root),
    alternates: alternatesOf(urlOf),
    langs_menu: languageMenu(lang, root, pathOf),
    og_locale: OG_LOCALE[lang],
    og_alternates: LANGUAGES.filter((l) => l !== lang).map((l) => `<meta property="og:locale:alternate" content="${OG_LOCALE[l]}">`).join('\n'),
    jsonld: scriptJson(jsonLd(lang, dict, youtubeId)),
    page_data: scriptJson(pageData),
    // The home page opens, as every page, with the band of the first counter (its method in the
    // home page's own counters, further down): the hero and its video fit the first screen.
    band: renderBand(census, dict, lang, '#census-method'),
    hero_class: youtubeOf(youtubeId) ? ' with-video' : '',
    video: videoBlock(lang, dict, root, youtubeId),
    video_og: videoOg(youtubeId),
    video_privacy: youtubeOf(youtubeId) ? `<li>${iconSvg('check', 15)} ${escapeHtml(dict.privacy.video)}</li>` : '',
    video_script: youtubeOf(youtubeId) ? `<script type="module" src="${root}video.js"></script>\n` : '',
    bip362,
    learn_home: articles.length ? learnSection(lang, dict, loadLearn(lang), articles, root) : '',
    learn_foot: articles.length ? `    <a class="foot-learn" href="${root}${learnPath(lang)}">${escapeHtml(dict.learn.nav)}</a>\n` : '',
    nav: navOf(lang, dict, root, { learn: articles.length > 0, current: 'check' }),
    menu: menuOf(lang, dict, root, { learn: articles.length > 0, current: 'check' }),
    census: renderCensus(census, dict, lang),
    custody_call: custodyCall(lang, dict, root),
    download: `${root}${downloadPath(lang)}`,
    bip_page: `${root}${bipPath(lang)}`,
    foot_by: footerLine(dict.footer.project),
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
    home: homeLinkOf(lang, root),
    hub: `${root}${learnPath(lang)}`,
    download: `${root}${downloadPath(lang)}`,
    bip_page: `${root}${bipPath(lang)}`,
    nav: navOf(lang, dict, root, { current }),
    menu: menuOf(lang, dict, root, { current }),
    figures: renderBand(census, dict, lang, `${root}${pathOf(lang)}#census-method`),
    langs_menu: languageMenu(lang, root, pathIn),
    og_locale: OG_LOCALE[lang],
    body_class: 'learn',
    head_more: '',
    foot_by: footerLine(dict.footer.project),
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
</section>
<section class="dl-sec" id="app" aria-labelledby="app-title">
<h2 id="app-title">${escapeHtml(d.shots_title)}</h2>
<div class="shots">${shots}</div>
${MAINNET_PROOF.live ? `<p class="dl-proof">${iconSvg('bitcoin', 17)}<span>${proofSaid(d.mainnet_text, lang).replace('{matrix}', out(MAINNET_MATRIX.url, escapeHtml(d.matrix_link)))} ${out(MAINNET_PROOF.url, `${escapeHtml(dict.custody.mainnet_link)} ${arrow(14)}`)}</span></p>` : ''}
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
<div class="dl-attest">${iconSvg('badge-check', 18)}<div><p>${escapeHtml(d.provenance_text)}</p>${commands([ATTESTATION_COMMAND])}</div></div>
<div class="dl-attest dl-minisign">${iconSvg('key-round', 18)}<div><p>${escapeHtml(d.minisign_text)}</p>${commands([MINISIGN_COMMAND])}<ul class="doc-links">${SIGNATURES.map((f) => `<li><a class="btn btn-secondary btn-sm sig-get" href="${releaseUrl(f)}">${iconSvg('download', 15)} <span>${said(d.get, { kind: f })}</span></a></li>`).join('')}<li><a class="btn btn-secondary btn-sm keys-get" href="${KEYS}">${iconSvg('key-round', 15)} <span>${escapeHtml(d.minisign_keys)}</span></a></li></ul></div></div>
<details class="first-launch"><summary>${iconSvg('monitor', 17)}<span>${escapeHtml(d.launch_title)}</span>${iconSvg('chevron-down', 18)}</summary>
<div class="first-launch-body">
<p>${escapeHtml(d.launch_text)}</p>
<div class="cmd-cards">
<div class="cmd-card"><h3>macOS</h3><p>${escapeHtml(d.launch_macos)}</p>${commands(macosCommands())}</div>
<div class="cmd-card"><h3>Windows</h3><p>${escapeHtml(d.launch_windows)}</p></div>
<div class="cmd-card"><h3>Linux</h3><p>${escapeHtml(d.launch_linux)}</p>${commands(linuxCommands())}</div>
</div>
</div>
</details>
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

/** A sentence on the proof on the main chain, in one language: {version} the app's, {txid} the
 * transaction that confirmed (a code that may break anywhere), {height} its block; {release} the
 * version the matrix on the main network played, whose link ({matrix}) the download page sets. */
function proofSaid(text, lang) {
  return said(text, { version: MAINNET_PROOF.version, height: numberIn(lang, MAINNET_PROOF.height), release: MAINNET_MATRIX.version }).replace('{txid}', `<code class="txid">${MAINNET_PROOF.txid}</code>`);
}

/** A whole number as a language writes it (Arabic with the digits its other texts use). */
export function numberIn(lang, n) {
  return new Intl.NumberFormat(lang === 'ar' ? 'ar-u-nu-latn' : lang, { maximumFractionDigits: 0 }).format(n);
}

/**
 * The page for custodians, in one language: what the custodian mode does, step by step with the
 * app's pictures; what a custodian would otherwise build, with the figures read from the repository
 * (`facts`, web/custody.mjs); what anyone can check (the audits, the CI, the provenance, the signing
 * policy, the review of BIP 362, the proof on the main chain); the offer and the way to write; who
 * makes the kit; and the questions an institution asks.
 */
export function renderCustody(lang, template, census = loadCensus(), facts = kitFacts()) {
  const dict = load(lang);
  const t = dict.custody;
  const path = custodyPath(lang);
  const v = learnValues(lang, dict, path, (l) => custodyPath(l), 'custody', census);
  const url = custodyUrl(lang);
  const f = figures(census, lang);
  const e = escapeHtml;
  const n = (x) => `<data value="${x}">${e(numberIn(lang, x))}</data>`;
  const arrow = (size = 15) => iconSvg('arrow-right', size).replace('class="ic"', 'class="ic flip"');
  const out = iconSvg('arrow-up-right', 14).replace('class="ic"', 'class="ic flip"');
  const go = (href, words, cls = 'how-link') => `<a class="${cls}" href="${e(href)}">${e(words)} ${href.startsWith('https://') ? out : arrow()}</a>`;
  const ic = (name, size = 20) => `<span class="cu-ic">${iconSvg(name, size)}</span>`;
  const sectionHead = (key, id, title = e(t[`${key}_title`]), text = t[`${key}_text`] === undefined ? '' : e(t[`${key}_text`])) =>
    `<div class="cu-head"><p class="eyebrow">${e(t[`${key}_eyebrow`])}</p><h2 id="${id}">${title}</h2>${text ? `<p>${text}</p>` : ''}</div>`;
  const shotOf = (step) => CUSTODY_SHOTS.find((s) => s.step === step);
  const mail = (words, cls = 'btn btn-primary cu-mail') => `<a class="${cls}" href="${e(MAILTO)}">${iconSvg('mail', 17)} <span>${e(words)}</span></a>`;
  const checks = (keys) => `<ul class="cu-checks">${keys.map((k) => `<li>${iconSvg('check', 16)}<span>${e(t[k])}</span></li>`).join('')}</ul>`;
  const visible = f.levels.visible;
  // A command breaks between its words only: a line never ends with the "--" of an option.
  const tokens = (line) => line.split(' ').map((w) => `<span class="tok">${e(w)}</span>`).join(' ');

  const hero = `<section class="cu-hero" aria-labelledby="cu-title"><div class="wrap">
${crumbs(dict, [[BRAND, v.home], [t.nav, null]])}
<div class="cu-hero-grid">
<div class="cu-hero-text">
<p class="eyebrow">${e(t.eyebrow)}</p>
<h1 id="cu-title">${e(t.h1)}</h1>
<p class="cu-lead">${e(t.lead)}</p>
<div class="cu-ctas">${mail(t.cta_pilot)}<a class="btn btn-secondary" href="${LINKS.guide}">${iconSvg('book-open', 17)} <span>${e(t.cta_guide)}</span></a></div>
<ul class="cu-tags"><li>${iconSvg('code-xml', 15)}<span>${e(t.tag_license)}</span></li><li>${iconSvg('package', 15)}<span>${e(t.tag_library)}</span></li><li>${iconSvg('key-round', 15)}<span>${e(t.tag_keys)}</span></li><li>${iconSvg('cloud-off', 15)}<span>${e(t.tag_offline)}</span></li></ul>
</div>
<div class="cu-cli"><p class="cu-cli-head">${iconSvg('terminal', 16)}<span>${e(t.cli_title)}</span></p><pre><code>${CLI_LINES.map((l) => `<span class="cmd">${tokens(l)}</span>`).join('')}</code></pre><p class="cu-cli-foot">${go(LINKS.cli, dict.download.docs_link)}</p></div>
</div>
</div></section>`;

  const problem = `<section class="cu-sec cu-problem" aria-labelledby="cu-problem-title"><div class="wrap">
${sectionHead('problem', 'cu-problem-title', said(t.problem_title, { p: visible.share }), said(t.problem_text, { btc: visible.btc, height: f.height, date: f.date }))}
<ul class="cu-cards">${[['search', 1], ['shield-check', 2], ['file-check', 3]].map(([icon, i]) => `<li>${ic(icon)}<h3>${e(t[`problem_${i}_title`])}</h3><p>${e(t[`problem_${i}_text`])}</p></li>`).join('')}</ul>
</div></section>`;

  const steps = STEPS.map((s, i) => {
    const shot = shotOf(s.key);
    const title = t[`step_${s.key}_title`];
    const alt = t.shot_alt.replace('{step}', title);
    return `<li class="cu-step" id="step-${s.key}"><div class="cu-step-text"><p class="cu-step-n"><span>${numberIn(lang, i + 1)}</span>${iconSvg(s.icon, 18)}</p><h3>${e(title)}</h3><p>${e(t[`step_${s.key}_text`])}</p></div>`
      + `<figure class="cu-shot"><a class="shot" href="${v.root}shots/${shot.file}"><img src="${v.root}shots/${shot.file}" width="${shot.width}" height="${shot.height}" alt="${e(alt)}" loading="lazy" decoding="async"></a></figure></li>`;
  }).join('\n');
  const design = [['keys', 'key-round'], ['offline', 'cloud-off'], ['gate', 'shield-check'], ['log', 'scroll-text'], ['api', 'plug']]
    .map(([k, icon]) => `<li>${ic(icon, 18)}<div><b>${e(t[`design_${k}_title`])}</b><p>${e(t[`design_${k}_text`])}</p></div></li>`).join('');
  const how = `<section class="cu-sec" id="steps" aria-labelledby="cu-steps-title"><div class="wrap">
${sectionHead('steps', 'cu-steps-title')}
<ol class="cu-steps">
${steps}
</ol>
<div class="cu-design"><h3>${e(t.design_title)}</h3><ul class="cu-design-list">${design}</ul><p class="cu-more">${go(LINKS.threat, t.design_link)}</p></div>
</div></section>`;

  const stats = [[facts.tests.total, 'stat_tests', 'tests'], [facts.vectors.reference, 'stat_vectors', 'vectors'], [facts.vectors.migration, 'stat_cases', 'cases'], [facts.crates, 'stat_crates', 'crates']]
    .map(([x, k, key]) => `<li data-stat="${key}"><b>${n(x)}</b><span>${e(t[k])}</span></li>`).join('');
  const rows = [1, 2, 3, 4, 5, 6, 7, 8].map((i) => {
    const kit = said(t[`build_${i}_kit`], { version: bip362Version(), reference: numberIn(lang, facts.vectors.reference) });
    return `<tr><th scope="row"><span class="cu-row-n">${numberIn(lang, i)}</span><span>${e(t[`build_${i}_need`])}</span></th><td>${iconSvg('check', 17)}<span>${kit}</span></td></tr>`;
  }).join('');
  const build = `<section class="cu-sec" id="build" aria-labelledby="cu-build-title"><div class="wrap">
${sectionHead('build', 'cu-build-title')}
<ul class="cu-stats">${stats}</ul>
<table class="cu-compare"><thead><tr><th scope="col">${e(t.build_need)}</th><th scope="col">${e(t.build_kit)}</th></tr></thead><tbody>${rows}</tbody></table>
<div class="cu-license"><p>${e(t.license_text)}</p><ul class="doc-links"><li><a class="btn btn-secondary btn-sm" href="${LINKS.crates}">${iconSvg('package', 15)} ${e(t.license_crates)}</a></li><li><a class="btn btn-secondary btn-sm" href="${LINKS.npm}">${iconSvg('package', 15)} ${e(t.license_npm)}</a></li><li><a class="btn btn-secondary btn-sm" href="${REPO}">${iconSvg('github', 15)} ${e(dict.header.github)}</a></li></ul></div>
</div></section>`;

  const audits = AUDITS.map((a) => {
    const text = a.key === 'security' ? said(t.audit_security_text, { medium: numberIn(lang, a.medium), low: numberIn(lang, a.low) }) : e(t[`audit_${a.key}_text`]);
    return `<li class="cu-audit" data-audit="${a.key}"><p class="cu-audit-name">${iconSvg(a.icon, 16)}<span>${e(t[`audit_${a.key}_title`])}</span></p><p class="cu-audit-figure"><b>${n(a.figure)}</b><span>${e(t[`audit_${a.key}_figure`])}</span></p><p class="cu-audit-text">${text}</p></li>`;
  }).join('');
  // The third security audit (2026-12-14): its verdicts, its defects, the wallets that held the funds.
  const audit3 = AUDIT3.figures.map((f) => {
    const text = f.key === 'defects'
      ? said(t.audit3_defects_text, { critical: numberIn(lang, f.critical), high: numberIn(lang, f.high) })
      : f.key === 'funds' ? said(t.audit3_funds_text, { core: AUDIT3.core }) : e(t[`audit3_${f.key}_text`]);
    return `<li class="cu-audit" data-audit="${f.key}"><p class="cu-audit-name">${iconSvg(f.icon, 16)}<span>${e(t[`audit3_${f.key}_title`])}</span></p><p class="cu-audit-figure"><b>${n(f.figure)}</b><span>${e(t[`audit3_${f.key}_figure`])}</span></p><p class="cu-audit-text">${text}</p></li>`;
  }).join('');
  const proof = MAINNET_PROOF.live
    ? `<p>${proofSaid(t.mainnet_live, lang)}</p>${go(MAINNET_PROOF.url, t.mainnet_link)}`
    : `<p>${said(t.mainnet_soon, { date: dateIn(lang, TESTNET4.date) })}</p>`;
  const evidence = `<section class="cu-sec" id="evidence" aria-labelledby="cu-proof-title"><div class="wrap">
${sectionHead('proof', 'cu-proof-title')}
<div class="cu-audits cu-audit3"><div class="cu-audits-head"><h3>${said(t.audit3_title, { date: dateIn(lang, AUDIT3.date) })}</h3><p>${e(t.audit3_text)}</p></div>
<ul class="cu-audit-list cu-audit-three">${audit3}</ul>
<p class="cu-more">${go(LINKS.notes, t.audits_notes)}</p></div>
<div class="cu-audits"><div class="cu-audits-head"><h3>${said(t.audits_title, { date: dateIn(lang, AUDIT_DATE) })}</h3><p>${e(t.audits_text)}</p></div>
<ul class="cu-audit-list">${audits}</ul>
<p class="cu-more">${go(LINKS.audits, t.audits_notes)}</p></div>
<ul class="cu-proofs">
<li class="cu-proof">${ic('workflow')}<h3>${e(t.ci_title)}</h3><p>${e(t.ci_text)}</p>${go(LINKS.ci, t.ci_link)}</li>
<li class="cu-proof">${ic('badge-check')}<h3>${e(t.provenance_title)}</h3><p>${e(t.provenance_text)}</p><pre><code><span class="cmd">${tokens(ATTESTATION_COMMAND)}</span></code></pre><p class="cu-minisign">${e(t.minisign_text)}</p><pre><code><span class="cmd">${tokens(MINISIGN_COMMAND)}</span></code></pre></li>
<li class="cu-proof">${ic('file-check')}<h3>${e(t.signing_title)}</h3><p>${e(t.signing_text)}</p>${go(SIGNING_POLICY, t.signing_link)}</li>
<li class="cu-proof cu-bip">${ic('book-open')}<h3>${e(t.bip_title)}</h3><p>${e(t.bip_text)}</p><blockquote class="cu-review" lang="en" dir="ltr"><p>${e(BIP362_REVIEW)}.</p></blockquote>${go(LINKS.bip362, t.bip_link)}</li>
<li class="cu-proof cu-mainnet" data-live="${MAINNET_PROOF.live}">${ic('bitcoin')}<h3>${e(t.mainnet_title)}</h3>${proof}</li>
</ul>
</div></section>`;

  const offer = `<section class="cu-sec" id="offer" aria-labelledby="cu-offer-title"><div class="wrap">
${sectionHead('offer', 'cu-offer-title')}
<div class="cu-offer">
<article class="cu-offer-card">${ic('flask-conical')}<h3>${e(t.pilot_title)}</h3><p>${e(t.pilot_text)}</p>${checks(['pilot_1', 'pilot_2', 'pilot_3'])}</article>
<article class="cu-offer-card">${ic('handshake')}<h3>${e(t.partner_title)}</h3><p>${e(t.partner_text)}</p>${checks(['partner_1', 'partner_2', 'partner_3'])}</article>
</div>
<aside class="cu-contact"><div><h3>${e(t.contact_title)}</h3><p>${e(t.contact_text)}</p><p class="cu-address">${iconSvg('mail', 15)}<a href="mailto:${CONTACT}">${CONTACT}</a></p></div>${mail(t.contact_button, 'btn btn-primary cu-mail cu-contact-btn')}</aside>
</div></section>`;

  const project = `<a class="cu-project" href="${AUTHORS.url}"><bdi>${e(AUTHORS.project)}</bdi></a>`;
  const team = TEAM.map((p) => {
    const text = e(t[p.text]).replace('{wallet}', `<bdi>${e(AUTHORS.wallet)}</bdi>`).replace('{vault}', `<bdi>${e(AUTHORS.vault)}</bdi>`);
    return `<li class="cu-person"><span class="cu-avatar">${iconSvg(p.icon, 22)}</span><div><h3>${e(p.name)}</h3><p class="cu-role">${e(t[p.role])}</p><p>${text}</p></div></li>`;
  }).join('');
  const who = `<section class="cu-sec cu-who" id="who" aria-labelledby="cu-who-title"><div class="wrap">
<div class="cu-head"><h2 id="cu-who-title">${e(t.who_title)}</h2><p>${e(t.who_lead).replace('{project}', project)}</p></div>
<ul class="cu-team">${team}</ul>
</div></section>`;

  const faqItems = [1, 2, 3, 4, 5, 6].map((i) => {
    const answer = i === 3 ? said(t.faq_a3, { date: dateIn(lang, AUDIT_DATE) }) : e(t[`faq_a${i}`]);
    return `<details${i === 1 ? ' open' : ''}><summary>${e(t[`faq_q${i}`])} ${iconSvg('chevron-down', 20)}</summary><p>${answer}</p></details>`;
  }).join('\n');
  const faq = `<section class="cu-sec" id="faq" aria-labelledby="cu-faq-title"><div class="wrap">
${sectionHead('faq', 'cu-faq-title')}
<div class="faq">
${faqItems}
</div>
</div></section>`;

  const main = `<div class="cu">
${hero}
${problem}
${how}
${build}
${evidence}
${offer}
${who}
${faq}
</div>`;
  const plain = (text) => text.replace('{date}', dateIn(lang, AUDIT_DATE));
  const ld = [
    { '@context': 'https://schema.org', '@type': 'WebPage', name: t.title, description: t.description, url, inLanguage: lang, isPartOf: { '@id': WEBSITE['@id'] }, publisher: ORGANIZATION },
    breadcrumbLd([[BRAND, urlOf(lang)], [t.nav, url]]),
    { '@context': 'https://schema.org', '@type': 'FAQPage', inLanguage: lang, mainEntity: [1, 2, 3, 4, 5, 6].map((i) => ({ '@type': 'Question', name: t[`faq_q${i}`], acceptedAnswer: { '@type': 'Answer', text: plain(t[`faq_a${i}`]) } })) },
  ];
  return keepTogether(fill(template, dict, {
    ...v,
    title: escapeHtml(`${t.title}${SEPARATOR}${BRAND}`),
    description: escapeHtml(t.description),
    head_links: head(url, (l) => custodyUrl(l)),
    og_type: 'website',
    og_title: escapeHtml(t.title),
    og_url: `<meta property="og:url" content="${url}">`,
    og_more: ogMore(lang),
    jsonld: `<script type="application/ld+json">${scriptJson(ld)}</script>`,
    body_class: 'learn custody',
    main,
  }, `${lang} custodians`));
}

/**
 * The page on BIP 362, in one language: the classifier at the top (web/bip362.js fills its result),
 * the sample buttons of the BIP's script vectors, the way to a whole wallet, the table of output
 * types with the levels the module gives them, why Taproot is exposed at rest, why published
 * estimates differ, and the questions of the page.
 */
export function renderBip(lang, template, census = loadCensus(), wasmSha256 = pageWasmSha256()) {
  const dict = load(lang);
  const t = dict.bip;
  const learn = loadLearn(lang);
  const path = bipPath(lang);
  const v = learnValues(lang, dict, path, (l) => bipPath(l), 'bip', census);
  const url = bipUrl(lang);
  const e = escapeHtml;
  const arrow = (size = 15) => iconSvg('arrow-right', size).replace('class="ic"', 'class="ic flip"');
  const go = (href, words) => `<a class="how-link" href="${e(href)}">${e(words)} ${arrow()}</a>`;
  const article = (slug) => go(`${v.root}${learnPath(lang, slug)}`, plainOf(learn[slug].title));
  const vectors = scriptVectors();
  const samples = SAMPLES.map((s) => {
    // No isolate around the figures: "v2" set apart from its word was drawn "2v" in Arabic and Hebrew.
    const words = s.name ? e(s.name) : e(filled(t[s.text], s.values ?? {}));
    return `<button type="button" class="b362-sample" data-id="${s.id}" data-script="${vectors.get(s.id).script_pubkey}" disabled>${words}</button>`;
  }).join('');
  const tags = [['globe', t.tag_history], ['cloud-off', t.tag_local]]
    .map(([icon, text]) => `<li>${iconSvg(icon, 15)}<span>${e(text)}</span></li>`)
    .concat(`<li>${iconSvg('monitor', 15)}<a href="${v.root}${downloadPath(lang)}">${e(t.tag_whole)}</a></li>`)
    .join('');
  const tool = `<section class="wizard b362-tool" id="classify" aria-labelledby="b362-tool-title">
<div class="body">
<h2 id="b362-tool-title">${e(t.tool_title)}</h2>
<noscript><p class="noscript">${e(dict.wizard.noscript)}</p></noscript>
<div class="field">${iconSvg('search', 20)}<input id="b362-input" type="text" aria-label="${e(t.input_label)}" placeholder="${e(t.input_placeholder)}" dir="ltr" spellcheck="false" autocomplete="off" autocapitalize="off"><button type="button" class="btn btn-primary btn-sm" id="b362-go" disabled>${e(t.classify)}</button></div>
<p class="b362-never">${iconSvg('lock', 14)}<span>${e(t.never_secret)}</span></p>
<div class="b362-samples" role="group" aria-labelledby="b362-samples-title"><p id="b362-samples-title">${e(t.samples)}</p>${samples}</div>
<div id="b362-result" aria-live="polite"><div class="empty-list">${iconSvg('clipboard-paste', 22)}<p>${e(t.empty)}</p></div></div>
</div>
<p class="integrity" id="integrity" data-state="loading">${iconSvg('loader', 14)} ${e(dict.wizard.module_loading)}</p>
</section>`;
  const rows = tableRows(pageGlue.classify_script, vectors).map((row) => {
    const name = row.name ? e(row.name) : e(t[row.text]);
    const tone = row.level === 'EXPOSED_AT_REST' ? 'lv-visible' : row.level === 'EXPOSED_ON_SPEND' ? 'lv-spend' : 'lv-unknown';
    return `<tr><th scope="row">${name}</th><td data-col="${e(t.col_holds)}">${e(t[row.holds])}</td><td data-col="${e(t.col_level)}"><code class="b362-pill ${tone}">${row.level}</code></td><td data-col="${e(t.col_action)}"><code>${row.action}</code></td></tr>`;
  }).join('\n');
  const section = (id, title, inner) => `<section class="b362-sec" id="${id}" aria-labelledby="${id}-title"><h2 id="${id}-title">${e(title)}</h2>
${inner}
</section>`;
  const paragraphs = (keys) => keys.map((k) => `<p>${e(t[k])}</p>`).join('');
  const list = (keys) => `<ul>${keys.map((k) => `<li>${e(t[k])}</li>`).join('')}</ul>`;
  const questions = [1, 2, 3, 4, 5, 6];
  const faqItems = questions.map((i) => `<details${i === 1 ? ' open' : ''}><summary>${e(t[`q${i}`])} ${iconSvg('chevron-down', 20)}</summary><p>${e(t[`a${i}`])}</p></details>`).join('\n');
  const main = `<div class="wrap learn-wrap b362">
${crumbs(dict, [[BRAND, v.home], ['BIP 362', null]])}
<div class="b362-head">
<p class="eyebrow">${e(t.eyebrow)}</p>
<h1>${e(t.h1)}</h1>
<p class="b362-lead">${e(t.lead)}</p>
<ul class="b362-tags">${tags}</ul>
</div>
${tool}
<aside class="to-check to-app"><div><h2>${e(t.whole_title)}</h2><p>${e(t.whole_text)}</p><p class="b362-links">${article('check-with-your-own-node')}</p></div><a class="btn btn-primary" href="${v.root}${downloadPath(lang)}">${iconSvg('download', 17)} ${e(dict.download.home_button)}</a></aside>
${section('types', t.table_title, `<p>${e(t.table_text)}</p>
<table class="b362-table"><thead><tr><th scope="col">${e(t.col_type)}</th><th scope="col">${e(t.col_holds)}</th><th scope="col">${e(t.col_level)}</th><th scope="col">${e(t.col_action)}</th></tr></thead><tbody>
${rows}
</tbody></table>
<dl class="b362-keys"><dt><code>MIGRATE</code></dt><dd>${e(t.action_migrate)}</dd><dt><code>SWEEP_WHEN_SPENDING</code></dt><dd>${e(t.action_sweep)}</dd></dl>`)}
${section('taproot', t.taproot_title, `${paragraphs(['taproot_1', 'taproot_2', 'taproot_3'])}<p>${article('why-bc1q-not-bc1p')}</p>`)}
${section('estimates', t.estimates_title, `<p>${e(t.estimates_text)}</p>${list(['estimates_1', 'estimates_2', 'estimates_3', 'estimates_4'])}${paragraphs(['estimates_blind', 'estimates_census'])}`)}
<section class="b362-sec" id="faq" aria-labelledby="faq-title"><h2 id="faq-title">${e(t.faq_title)}</h2>
<div class="faq">
${faqItems}
</div>
<p class="b362-links">${article('bip-362-explained')} ${article('exposure-levels')} ${article('bip-360-361-362-compared')} ${article('bip-360-p2mr')} ${article('bip-361-explained')} <a class="how-link" href="${BIP_PULL}">bitcoin/bips#2294 ${iconSvg('arrow-up-right', 14).replace('class="ic"', 'class="ic flip"')}</a></p>
</section>
${toCheck(dict, `${v.home}#check`)}
</div>`;
  const ld = [
    { '@context': 'https://schema.org', '@type': 'WebPage', name: t.title, description: t.description, url, inLanguage: lang, isPartOf: { '@id': WEBSITE['@id'] }, publisher: ORGANIZATION },
    breadcrumbLd([[BRAND, urlOf(lang)], ['BIP 362', url]]),
    { '@context': 'https://schema.org', '@type': 'FAQPage', inLanguage: lang, mainEntity: questions.map((i) => ({ '@type': 'Question', name: t[`q${i}`], acceptedAnswer: { '@type': 'Answer', text: t[`a${i}`] } })) },
  ];
  const pageData = {
    lang,
    t,
    wizard: { server_label: dict.wizard.server_label, module_ready: dict.wizard.module_ready, module_failed: dict.wizard.module_failed },
    dyn: dict.dyn,
    levels: dict.levels,
    servers: SERVERS,
    cli: `${v.root}${learnPath(lang, 'check-with-your-own-node')}`,
    cli_title: plainOf(learn['check-with-your-own-node'].title),
    wasm_sha256: wasmSha256,
  };
  return keepTogether(fill(template, dict, {
    ...v,
    title: escapeHtml(`${t.title}${SEPARATOR}${BRAND}`),
    description: escapeHtml(t.description),
    head_links: head(url, (l) => bipUrl(l)),
    og_type: 'website',
    og_title: escapeHtml(t.title),
    og_url: `<meta property="og:url" content="${url}">`,
    og_more: ogMore(lang),
    jsonld: `<script type="application/ld+json">${scriptJson(ld)}</script>`,
    head_more: `\n<script type="application/json" id="page-data">${scriptJson(pageData)}</script>\n<script type="module" src="${v.root}bip362.js"></script>`,
    body_class: 'learn bip362',
    main,
  }, `${lang} bip-362`));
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
  // No script here: a page nobody meant to reach is offered no language.
  return keepTogether(fill(template.replace('\n<script type="module" src="{{root}}lang-offer.js"></script>', ''), dict, {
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
    bip_page: `/${bipPath('en')}`,
    nav: navOf('en', dict, '/'),
    menu: menuOf('en', dict, '/'),
    figures: renderBand(census, dict, 'en', '/#census-method'),
    foot_by: footerLine(dict.footer.project),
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
    { urlIn: custodyUrl, lastmod: CUSTODY_DATE },
    { urlIn: bipUrl, lastmod: BIP_DATE },
  ];
}

/** The video of the home page as Google's video sitemap describes it, under each home page's address:
 * the site's poster and YouTube's player (empty without a video). */
export function sitemapVideo(youtubeId = YOUTUBE_ID) {
  const yt = youtubeOf(youtubeId);
  if (!yt) return '';
  const xml = (t) => t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  return [
    '    <video:video>',
    `      <video:thumbnail_loc>${videoUrl(VIDEO.poster)}</video:thumbnail_loc>`,
    `      <video:title>${xml(VIDEO.name)}</video:title>`,
    `      <video:description>${xml(VIDEO.description)}</video:description>`,
    `      <video:player_loc>${yt.embed}</video:player_loc>`,
    `      <video:duration>${VIDEO.seconds}</video:duration>`,
    `      <video:publication_date>${VIDEO.uploadDate}</video:publication_date>`,
    '    </video:video>',
  ].join('\n');
}

export function sitemap(articles = ARTICLES, youtubeId = YOUTUBE_ID) {
  const video = sitemapVideo(youtubeId);
  const urls = sitemapPages(articles).flatMap(({ urlIn, lastmod }) => {
    const alternates = [...LANGUAGES.map((l) => `    <xhtml:link rel="alternate" hreflang="${l}" href="${urlIn(l)}"/>`), `    <xhtml:link rel="alternate" hreflang="x-default" href="${urlIn('en')}"/>`].join('\n');
    const more = urlIn === urlOf && video ? `\n${video}` : '';
    return LANGUAGES.map((l) => `  <url>\n    <loc>${urlIn(l)}</loc>\n${lastmod ? `    <lastmod>${lastmod}</lastmod>\n` : ''}${alternates}${more}\n  </url>`);
  });
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml"${video ? ' xmlns:video="http://www.google.com/schemas/sitemap-video/1.1"' : ''}>\n${urls.join('\n')}\n</urlset>\n`;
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
  const pageManifest = JSON.parse(readFileSync(join(PAGE_PKG, 'manifest.json'), 'utf8'));
  mkdirSync(join(out, 'pkg', 'page'), { recursive: true });
  for (const name of MODULE_FILES) {
    const bytes = readFileSync(join(PAGE_PKG, name));
    const listed = pageManifest.artifacts.find((a) => a.file === name);
    if (!listed || listed.sha256 !== sha256(bytes)) {
      throw new Error(`wasm/pkg-page/${name} is not the artifact its manifest hashes: run node wasm/build.mjs`);
    }
    cpSync(join(PAGE_PKG, name), join(out, 'pkg', 'page', name));
  }
  const shotFaults = [...checkShots(), ...checkShots(CUSTODY_SHOTS)];
  if (shotFaults.length) throw new Error(shotFaults.join('; '));
  const censusFaults = checkCensus(census);
  if (censusFaults.length) throw new Error(censusFaults.join('; '));
  mkdirSync(join(out, 'data'), { recursive: true });
  writeFileSync(join(out, 'data', 'exposure-census.json'), `${JSON.stringify(census, null, 2)}\n`);
  mkdirSync(join(out, 'shots'), { recursive: true });
  for (const s of [...SHOTS, ...CUSTODY_SHOTS]) cpSync(join(WEB_DIR, 'shots', s.file), join(out, 'shots', s.file));
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  const bip362 = bip362Version();
  const learnTemplate = readFileSync(join(WEB_DIR, 'learn.html'), 'utf8');
  const facts = kitFacts();
  const write = (path, html) => {
    mkdirSync(join(out, path), { recursive: true });
    writeFileSync(join(out, path, 'index.html'), html);
    const bareAlias = bareAliasOf(path);
    if (bareAlias !== null) {
      writeFileSync(join(out, bareAlias), html);
    }
  };
  for (const lang of LANGUAGES) {
    write(pathOf(lang), renderPage(lang, template, wasmSha256, bip362, ARTICLES, census));
    write(learnPath(lang), renderHub(lang, learnTemplate, ARTICLES, census));
    for (const article of ARTICLES) write(learnPath(lang, article.slug), renderArticle(lang, learnTemplate, article, ARTICLES, census));
    write(downloadPath(lang), renderDownload(lang, learnTemplate, census));
    write(custodyPath(lang), renderCustody(lang, learnTemplate, census, facts));
    write(bipPath(lang), renderBip(lang, learnTemplate, census, sha256(readFileSync(join(out, 'pkg', 'page', 'bmk_wasm_bg.wasm')))));
  }
  writeFileSync(join(out, NOT_FOUND_PAGE), renderNotFound(learnTemplate, census));
  for (const name of ASSETS) cpSync(join(WEB_DIR, name), join(out, name));
  for (const name of FONTS) cpSync(join(WEB_DIR, 'fonts', name), join(out, 'fonts', name));
  mkdirSync(join(out, VIDEO.dir), { recursive: true });
  for (const name of VIDEO_FILES) cpSync(join(WEB_DIR, VIDEO.dir, name), join(out, VIDEO.dir, name));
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
