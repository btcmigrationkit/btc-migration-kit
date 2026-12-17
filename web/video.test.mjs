// The presentation video of the home page (2026-12-15), played by YouTube so that a play on the site
// counts there: the site's own picture of it and its words under the hero's text, a link to its page
// on YouTube that web/video.js opens in a modal window, where YouTube's player (youtube-nocookie.com)
// is created on the click and removed on the close; a VideoObject in the structured data of the
// sixteen home pages, og:video in their head, the video in the sitemap, all from YOUTUBE_ID
// (web/build.mjs); the CSP lets that one frame in. Built once in a temporary folder, no network, no
// browser (the window is driven on a document that keeps what the script does):
//
//   node --test web/video.test.mjs
//
//   PASSING   every home page shows the link, its picture and its words in its language (YouTube
//             named), holds the window with no player yet, runs web/video.js and says in its privacy
//             section that YouTube plays the video; its structured data and its head describe the
//             video; a click creates the player with its address, title, rights and referrer policy,
//             opens the window and locks the page; the close button removes the player and gives
//             everything back;
//   BREAKING  an id YouTube would refuse stops the build, named; a click for a new tab is left to the
//             browser; a browser without a modal <dialog>, a page without the video, or a window
//             naming another player keeps the plain link; the CSP lets in YouTube's player frame and
//             nothing else of another origin: no script, picture or media of YouTube, no other frame;
//   NEUTRAL   with no YOUTUBE_ID the home page is the page without the video, byte for byte, its CSP
//             the one of before; the other pages hold nothing of the video; the built pages hold no
//             frame and load nothing from YouTube before the click; the id changes the video's parts
//             only;
//   INVERSE   Escape and a click beside the window close it as its button does, removing the player;
//             a click inside does not; opening twice creates one player; reopening creates a new one;
//             without YOUTUBE_ID nothing names YouTube, with it every place does; YouTube's player
//             speaks the page's language, and Arabic and Hebrew run right to left while the play mark
//             keeps its way, the styles naming the sides of the reading direction;
//   DERIVED   the site serves the two pictures and no video file, each within its budget, at the
//             sizes declared; the poster is a frame where the counters have stopped, showing the
//             census's own figures; the duration is the one the structured data and the sitemap
//             give; the words pass each language's check; PRIVACY.md says what the page does; no text
//             says what the kit keeps out of its pages.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ARTICLES } from './learn.mjs';
import { KIT_DIR, SITE, VIDEO, VIDEO_FILES, WEB_DIR, YOUTUBE_ID, YOUTUBE_ID_FORMAT, YOUTUBE_PLAYER, build, bipPath, csp, custodyPath, downloadPath, learnPath, pathOf, renderPage, sitemap, sitemapVideo, tree, urlOf, videoLd, videoUrl, youtubeOf, isPageFile } from './build.mjs';
import { LANGUAGES, RTL, check, load } from './i18n/check.mjs';
import { figures, loadCensus } from './census.mjs';
import { LUCIDE } from './icons.js';
import { ALLOW, PLAYER, REFERRER, wireVideo } from './video.js';
import { CLAIMS, TYPOGRAPHY } from '../scripts/repo-checks.mjs';

let FILES;
let DIST;
test.before(() => {
  DIST = join(mkdtempSync(join(tmpdir(), 'bmk-web-video-')), 'dist');
  build(DIST);
  FILES = tree(DIST);
});
test.after(() => rmSync(join(DIST, '..'), { recursive: true, force: true }));

const ID = 'xyFzRDFJbBQ';
const playerOf = (lang) => `https://www.youtube-nocookie.com/embed/${ID}?autoplay=1&rel=0&cc_load_policy=1&hl=${lang}`;
const escaped = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const home = (lang) => FILES.get(`${pathOf(lang)}index.html`).toString('utf8');
const ldOf = (html) => JSON.parse(html.match(/<script type="application\/ld\+json">(.*?)<\/script>/s)[1]);
const videoOf = (html) => ldOf(html).find((x) => x['@type'] === 'VideoObject');
const template = () => readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
const rootOf = (lang) => '../'.repeat(pathOf(lang).split('/').filter(Boolean).length);
const render = (lang, id, t = template()) => renderPage(lang, t, '00', '0.8.1', ARTICLES, loadCensus(), id);
/** The words the site keeps out of what it says of the video. */
const KEPT_OUT = /post[- ]?quant|quantum|quantique|\bfree\b|gratuit|\bhack/i;

/** A document that keeps what the video's script does: its listeners, the focus, the page's classes,
 * the window's state and the frames it creates. */
function fakePage({ modal = true, withVideo = true, player = playerOf('en') } = {}) {
  const target = (o) => Object.assign(o, {
    l: {},
    addEventListener(type, f) { (this.l[type] ??= []).push(f); },
    fire(type, more = {}) {
      const event = { type, target: this, defaultPrevented: false, button: 0, preventDefault() { this.defaultPrevented = true; }, ...more };
      for (const f of this.l[type] ?? []) f(event);
      return event;
    },
  });
  const classes = new Set();
  const created = [];
  const frameBox = { children: [], append(...c) { for (const x of c) { x.parent = this; this.children.push(x); } } };
  const doc = target({
    body: { id: 'body' },
    documentElement: { classList: { add: (c) => classes.add(c), remove: (c) => classes.delete(c), contains: (c) => classes.has(c) } },
    createElement(tag) {
      const node = { tag, attributes: {}, parent: null, setAttribute(n, v) { this.attributes[n] = v; }, remove() { if (this.parent) this.parent.children = this.parent.children.filter((x) => x !== this); this.parent = null; } };
      created.push(node);
      return node;
    },
  });
  doc.activeElement = doc.body;
  const focusable = (o) => Object.assign(o, { focus() { doc.activeElement = o; } });
  const trigger = focusable(target({ id: 'video-open' }));
  const close = focusable(target({ id: 'video-close' }));
  const panel = target({ id: 'panel' });
  const attributes = { 'data-player': player, 'data-title': 'BTC Migration Kit in 80 seconds' };
  const dialog = target({
    open: false, opened: 0,
    getAttribute: (n) => attributes[n] ?? null,
    contains(x) { return x === this || x === close || x === panel || frameBox.children.includes(x); },
    querySelector(s) { return s === '.video-frame' ? frameBox : s === '.video-close' ? close : null; },
    close() { if (!this.open) return; this.open = false; this.fire('close'); },
  });
  if (modal) dialog.showModal = function showModal() { this.open = true; this.opened += 1; };
  doc.getElementById = (id) => (withVideo ? { 'video-open': trigger, 'video-dialog': dialog }[id] : null) ?? null;
  return { doc, trigger, dialog, close, panel, classes, frameBox, created };
}

/** The state the page is given back in once the window is closed: no player left. */
function assertGivenBack({ doc, trigger, dialog, classes, frameBox }, how) {
  assert.equal(dialog.open, false, `${how}: the window is closed`);
  assert.deepEqual(frameBox.children, [], `${how}: the player is removed, so the video stops`);
  assert.equal(classes.has('video-locked'), false, `${how}: the page scrolls again`);
  assert.equal(doc.activeElement, trigger, `${how}: the focus is back on the link`);
}

// ---- PASSING -------------------------------------------------------------------------------------

test('PASSING: every home page shows the link, its picture and its words in its language, the window with no player yet, its script, and its privacy section names YouTube', () => {
  for (const lang of LANGUAGES) {
    const html = home(lang);
    const dict = load(lang);
    const root = rootOf(lang);
    const hero = html.match(/<section class="hero with-video">[\s\S]*?<\/section>/)[0];
    const link = hero.match(/<a class="video-open" id="video-open" href="([^"]+)" aria-haspopup="dialog" aria-controls="video-dialog">([\s\S]*?)<\/a>/);
    assert.ok(link, `${lang}: the link`);
    assert.equal(link[1], `https://www.youtube.com/watch?v=${ID}`, `${lang}: without the script, the video's page`);
    assert.ok(link[2].includes(`<img src="${root}video/${VIDEO.thumb}" srcset="${root}video/${VIDEO.thumb} 768w, ${root}video/${VIDEO.poster} 1280w" sizes="(min-width: 1024px) 480px, calc(100vw - 36px)" width="768" height="432" alt="" fetchpriority="high">`), `${lang}: the site's own picture, its box reserved`);
    assert.ok(link[2].includes(`<b>${escaped(dict.video.watch)}</b><span>${escaped(dict.video.note)}</span><small>${escaped(dict.video.from)}</small>`), `${lang}: its words`);
    // In the hero: after the title, before the paragraph (the order a phone shows; a laptop sets the
    // video beside the text), before the address check.
    assert.ok(hero.indexOf('</h1>') < hero.indexOf('id="video-open"') && hero.indexOf('id="video-open"') < hero.indexOf('class="sub"') && html.indexOf('id="video-open"') < html.indexOf('id="check"'), `${lang}: in the hero, after the title, before the paragraph`);
    // The main content opens with the band of the first counter, then the hero; the three counters
    // come under the address check.
    const main = html.match(/<main>\n([\s\S]*?)<\/main>/)[1];
    assert.ok(/^<section class="census-band lv-visible"[\s\S]*?<\/section>\n {2}<section class="hero with-video">/.test(main), `${lang}: the band, then the hero`);
    assert.ok(html.indexOf('id="check"') < html.indexOf('id="census"'), `${lang}: the counters under the address check`);
    const dialog = hero.match(/<dialog class="video-dialog" id="video-dialog" aria-labelledby="video-title" aria-modal="true" data-player="([^"]+)" data-title="([^"]+)">([\s\S]*?)<\/dialog>/);
    assert.ok(dialog, `${lang}: the window`);
    assert.equal(dialog[1], escaped(playerOf(lang)), `${lang}: the player it will create`);
    assert.equal(dialog[2], escaped(dict.video.title), lang);
    const d = dialog[3];
    assert.ok(d.includes(`<h2 id="video-title">${escaped(dict.video.title)}</h2>`), `${lang}: the window's name`);
    assert.ok(d.includes(`<button type="button" class="video-close" aria-label="${escaped(dict.video.close)}">`), `${lang}: its close button`);
    assert.ok(d.includes('<div class="video-frame"></div>'), `${lang}: no player before the click`);
    assert.ok(d.includes(`<a class="how-link video-yt" href="https://www.youtube.com/watch?v=${ID}">${escaped(dict.video.youtube)} <svg`), `${lang}: the link to YouTube`);
    assert.ok(html.includes(`<script type="module" src="${root}video.js"></script>\n</head>`), `${lang}: the script`);
    const privacy = html.match(/<div class="privacy-card">[\s\S]*?<\/div>/)[0];
    assert.ok(privacy.includes(`${escaped(dict.privacy.local_3)}</li><li><svg`) && privacy.includes(` ${escaped(dict.privacy.video)}</li></ul>`), `${lang}: the privacy section says it`);
  }
});

test('PASSING: the structured data and the head of every home page describe the video: the site\'s poster, YouTube\'s player and page, its date and duration', () => {
  for (const lang of LANGUAGES) {
    const html = home(lang);
    const v = videoOf(html);
    assert.ok(v, lang);
    assert.deepEqual(Object.keys(v).sort(), ['@context', '@id', '@type', 'description', 'duration', 'embedUrl', 'inLanguage', 'name', 'publisher', 'thumbnailUrl', 'uploadDate', 'url'].sort(), lang);
    assert.equal(v.name, VIDEO.name);
    assert.deepEqual(v.thumbnailUrl, [`${SITE}/video/${VIDEO.poster}`]);
    assert.equal(v.embedUrl, `https://www.youtube.com/embed/${ID}`);
    assert.equal(v.url, `https://www.youtube.com/watch?v=${ID}`);
    assert.equal(v.uploadDate, '2026-12-15');
    assert.equal(v.duration, 'PT1M23S');
    assert.equal(v.inLanguage, 'en');
    assert.equal(v.publisher['@id'], `${SITE}/#organization`);
    assert.ok(ldOf(html).some((x) => x['@id'] === `${SITE}/#organization`), `${lang}: the publisher is on the page`);
    for (const words of ['BIP 360', 'BIP 361', 'BIP 362', 'P2MR', 'Taproot', 'BTC Migration Kit']) assert.ok(v.description.includes(words), `${lang}: the description names ${words}`);
    for (const tag of [`<meta property="og:video" content="https://www.youtube.com/embed/${ID}">`, `<meta property="og:video:secure_url" content="https://www.youtube.com/embed/${ID}">`, '<meta property="og:video:type" content="text/html">', '<meta property="og:video:width" content="1280">', '<meta property="og:video:height" content="720">']) {
      assert.ok(html.includes(tag), `${lang}: ${tag}`);
    }
  }
});

test('PASSING: a click creates YouTube\'s player with its address, title, rights and referrer policy, opens the window and locks the page; the close button removes it and gives everything back', () => {
  const page = fakePage();
  page.trigger.focus();
  assert.ok(wireVideo(page.doc));
  assert.deepEqual(page.frameBox.children, [], 'no player before the click');
  const click = page.trigger.fire('click');
  assert.equal(click.defaultPrevented, true, 'the link does not leave the page');
  assert.equal(page.dialog.open, true);
  assert.equal(page.frameBox.children.length, 1);
  const frame = page.frameBox.children[0];
  assert.equal(frame.tag, 'iframe');
  assert.deepEqual(frame.attributes, { src: playerOf('en'), title: 'BTC Migration Kit in 80 seconds', allow: 'autoplay; encrypted-media; picture-in-picture; fullscreen', allowfullscreen: '', referrerpolicy: 'strict-origin-when-cross-origin' });
  assert.deepEqual([PLAYER, ALLOW, REFERRER], [`${YOUTUBE_PLAYER}/embed/`, frame.attributes.allow, frame.attributes.referrerpolicy]);
  assert.equal(page.classes.has('video-locked'), true, 'the page behind does not scroll');
  assert.equal(page.doc.activeElement, page.close, 'the focus is in the window');
  page.close.fire('click');
  assertGivenBack(page, 'the close button');
});

test('PASSING: YOUTUBE_ID is the video\'s id on YouTube, and the sitemap gives its player under the sixteen home pages', () => {
  assert.equal(YOUTUBE_ID, ID);
  assert.deepEqual(youtubeOf(ID, 'fr'), { embed: `https://www.youtube.com/embed/${ID}`, watch: `https://www.youtube.com/watch?v=${ID}`, player: playerOf('fr') });
  const xml = FILES.get('sitemap.xml').toString('utf8');
  assert.ok(xml.includes('xmlns:video="http://www.google.com/schemas/sitemap-video/1.1"'));
  const withVideo = [...xml.matchAll(/<url>([\s\S]*?)<\/url>/g)].map((m) => m[1]).filter((u) => u.includes('<video:video>'));
  assert.deepEqual(withVideo.map((u) => u.match(/<loc>([^<]+)<\/loc>/)[1]).sort(), LANGUAGES.map(urlOf).sort());
  for (const u of withVideo) {
    for (const tag of [`<video:thumbnail_loc>${videoUrl(VIDEO.poster)}</video:thumbnail_loc>`, `<video:player_loc>https://www.youtube.com/embed/${ID}</video:player_loc>`, `<video:duration>${VIDEO.seconds}</video:duration>`, `<video:publication_date>${VIDEO.uploadDate}</video:publication_date>`, `<video:title>${VIDEO.name}</video:title>`]) assert.ok(u.includes(tag), tag);
    assert.ok(!u.includes('content_loc'), 'the file is YouTube\'s, not the site\'s');
  }
});

// ---- BREAKING ------------------------------------------------------------------------------------

test('BREAKING: an id YouTube would refuse stops the build, named', () => {
  for (const bad of ['short', 'xyFzRDFJbBQx', 'xyFzRDFJbB?', 'xyFzRDFJ bQ', '"><script>', 'https://youtu.be/xyFzRDFJbBQ', '../../../../x', 'xyFzRDFJbB\u00e9']) {
    assert.doesNotMatch(bad, YOUTUBE_ID_FORMAT, bad);
    for (const f of [() => youtubeOf(bad), () => videoLd(bad), () => sitemapVideo(bad), () => csp(bad), () => render('en', bad)]) assert.throws(f, /is not a YouTube video id/, bad);
  }
});

test('BREAKING: a click for a new tab is left to the browser; without a modal <dialog>, without the video or with another player, the plain link stays', () => {
  for (const more of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { altKey: true }, { button: 1 }]) {
    const page = fakePage();
    wireVideo(page.doc);
    const click = page.trigger.fire('click', more);
    assert.equal(click.defaultPrevented, false, JSON.stringify(more));
    assert.equal(page.dialog.open, false, JSON.stringify(more));
    assert.deepEqual(page.created, [], JSON.stringify(more));
  }
  for (const page of [fakePage({ modal: false }), fakePage({ player: `https://www.youtube.com/embed/${ID}` }), fakePage({ player: 'https://example.com/embed/x' }), fakePage({ player: `javascript:alert(1)//${PLAYER}` }), fakePage({ player: null })]) {
    assert.equal(wireVideo(page.doc), null);
    assert.deepEqual(page.trigger.l, {}, 'nothing listens to the link: it opens the video\'s page');
  }
  assert.equal(wireVideo(fakePage({ withVideo: false }).doc), null);
});

test('BREAKING: the CSP lets in YouTube\'s player frame and nothing else of another origin', () => {
  const policy = Object.fromEntries(csp().split('; ').map((d) => [d.split(' ')[0], d.split(' ').slice(1)]));
  assert.deepEqual(policy['frame-src'], ['https://www.youtube-nocookie.com']);
  assert.deepEqual(policy['default-src'], ["'none'"]);
  assert.equal(policy['media-src'], undefined, 'no media: default-src none');
  assert.equal(policy['child-src'], undefined);
  assert.deepEqual(policy['script-src'], ["'self'", "'wasm-unsafe-eval'"]);
  assert.deepEqual(policy['img-src'], ["'self'"]);
  assert.deepEqual(policy['style-src'], ["'self'"]);
  assert.ok(!policy['connect-src'].some((o) => /youtube|google|ytimg/.test(o)));
  assert.equal((csp().match(/youtube/g) ?? []).length, 1, 'YouTube is named once, for the frame');
});

// ---- NEUTRAL -------------------------------------------------------------------------------------

test('NEUTRAL: with no YOUTUBE_ID the home page is the page without the video, byte for byte, its CSP the one of before', () => {
  const t = template();
  const bare = t.replace('{{video_og}}', '').replace('{{video_script}}', '').replace('{{video}}', '').replace('{{video_privacy}}', '');
  assert.notEqual(bare, t);
  assert.ok(!/video/.test(bare), 'the bare template names nothing of the video');
  for (const lang of LANGUAGES) {
    const none = render(lang, '');
    assert.equal(none, render(lang, '', bare), lang);
    assert.ok(!/video|youtube/i.test(none), `${lang}: nothing of the video`);
  }
  assert.equal(csp(''), "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self' https://blockstream.info https://btcscan.org https://mempool.bitaroo.net https://mempool.ninja https://mempool.space; base-uri 'none'; form-action 'none'");
  assert.equal(sitemap(ARTICLES, ''), sitemap(ARTICLES, ID).replace(/\n {4}<video:video>[\s\S]*?<\/video:video>/g, '').replace(' xmlns:video="http://www.google.com/schemas/sitemap-video/1.1"', ''));
});

test('NEUTRAL: the other pages hold nothing of the video, and no built page holds a frame or loads anything from YouTube before the click', () => {
  for (const lang of LANGUAGES) {
    for (const path of [learnPath(lang), learnPath(lang, ARTICLES[0].slug), downloadPath(lang), custodyPath(lang), bipPath(lang)]) {
      const html = FILES.get(`${path}index.html`).toString('utf8');
      assert.ok(!/video\.js|video-open|video-dialog|og:video|VideoObject|data-player/.test(html), `${path}: nothing of the video`);
    }
    assert.equal([...home(lang).matchAll(/<img [^>]*video\//g)].length, 1, `${lang}: one picture, the site's own`);
  }
  // The CSP, one on every page, is the only place they name YouTube.
  const withoutCsp = (html) => html.replace(`<meta http-equiv="Content-Security-Policy" content="${csp()}">`, '');
  assert.ok(!/video|youtube/i.test(withoutCsp(FILES.get('404.html').toString('utf8'))), '404');
  for (const lang of LANGUAGES) assert.ok(!/youtube/i.test(withoutCsp(FILES.get(`${downloadPath(lang)}index.html`).toString('utf8'))), lang);
  for (const [name, bytes] of FILES) {
    if (!isPageFile(name)) continue;
    const html = bytes.toString('utf8');
    assert.ok(!/<iframe/i.test(html), `${name}: no frame`);
    assert.ok(!/(?:src|poster|srcset)="[^"]*(youtube|ytimg|googlevideo)/i.test(html), `${name}: nothing loaded from YouTube`);
    assert.ok(!/<link [^>]*(youtube|ytimg)/i.test(html), `${name}: no preconnect or preload to YouTube`);
  }
});

test('NEUTRAL: the id changes the video\'s parts only: its link and window, its head, its script, its privacy line, its structured data and the frame of the CSP', () => {
  for (const lang of LANGUAGES) {
    const set = render(lang, ID);
    const without = set.replace(/<meta property="og:video" [\s\S]*?<meta property="og:video:height" content="720">\n/, '')
      .replace(/<script type="module" src="[./]*video\.js"><\/script>\n/, '')
      .replace(/ {6}<a class="video-open"[\s\S]*?<\/dialog>\n/, '')
      .replace(/<li><svg[^>]*>(?:(?!<\/svg>).)*<\/svg> [^<]*YouTube[^<]*<\/li>/, '')
      .replace(' frame-src https://www.youtube-nocookie.com;', '')
      .replace('<section class="hero with-video">', '<section class="hero">')
      .replace(/<script type="application\/ld\+json">(.*?)<\/script>/s, (_, json) => `<script type="application/ld+json">${JSON.stringify(JSON.parse(json).filter((x) => x['@type'] !== 'VideoObject')).replace(/</g, '\\u003c')}</script>`);
    assert.equal(without, render(lang, ''), lang);
  }
});

// ---- INVERSE -------------------------------------------------------------------------------------

test('INVERSE: Escape and a click beside the window close it as its button does; a click inside does not; one player at a time, a new one each time', () => {
  const escape = fakePage();
  wireVideo(escape.doc);
  escape.trigger.fire('click');
  assert.equal(escape.dialog.fire('keydown', { key: 'Escape' }).defaultPrevented, true);
  assertGivenBack(escape, 'Escape');

  const beside = fakePage();
  wireVideo(beside.doc);
  beside.trigger.fire('click');
  beside.dialog.fire('click', { target: beside.panel });
  beside.dialog.fire('click', { target: beside.frameBox.children[0] });
  beside.dialog.fire('keydown', { key: 'Tab' });
  assert.equal(beside.dialog.open, true, 'a click inside the window, or another key, leaves it open');
  assert.equal(beside.frameBox.children.length, 1);
  beside.dialog.fire('click');
  assertGivenBack(beside, 'the backdrop');

  // The browser's own Escape (a close the script did not ask for) gives back the same.
  const browser = fakePage();
  wireVideo(browser.doc);
  browser.trigger.fire('click');
  browser.dialog.close();
  assertGivenBack(browser, 'the browser');

  const twice = fakePage();
  wireVideo(twice.doc);
  twice.trigger.fire('click');
  twice.trigger.fire('click');
  assert.equal(twice.dialog.opened, 1);
  assert.equal(twice.created.length, 1, 'one player');
  // Focus that reaches the page behind is brought back into the window; inside, it stays.
  twice.doc.fire('focusin', { target: twice.trigger });
  assert.equal(twice.doc.activeElement, twice.close);
  twice.panel.focus = () => { twice.doc.activeElement = twice.panel; };
  twice.panel.focus();
  twice.doc.fire('focusin', { target: twice.panel });
  assert.equal(twice.doc.activeElement, twice.panel);
  twice.close.fire('click');
  twice.trigger.fire('click');
  assert.equal(twice.created.length, 2, 'reopened, a new player, from the start');
  assert.deepEqual(twice.frameBox.children, [twice.created[1]]);
});

test('INVERSE: without YOUTUBE_ID nothing names YouTube; with it the page, its head, its data, the sitemap and the CSP do', () => {
  assert.equal(youtubeOf(''), null);
  assert.equal(videoLd(''), null);
  assert.equal(sitemapVideo(''), '');
  assert.ok(!/youtube/i.test(csp('')) && !/youtube/i.test(sitemap(ARTICLES, '')));
  assert.ok(!ldOf(render('fr', '')).some((x) => x['@type'] === 'VideoObject'));
  const set = render('fr', ID);
  for (const part of ['class="video-open"', 'og:video', 'video.js', 'youtube-nocookie.com/embed/', '"VideoObject"', `frame-src ${YOUTUBE_PLAYER}`]) assert.ok(set.includes(part), part);
  assert.ok(sitemap(ARTICLES, ID).includes('<video:player_loc>'));
});

test('INVERSE: YouTube\'s player speaks the page\'s language; Arabic and Hebrew run right to left while the play mark keeps its way, the styles naming the sides of the reading direction', () => {
  for (const lang of LANGUAGES) {
    const html = home(lang);
    assert.ok(html.includes(`data-player="${escaped(playerOf(lang))}"`), `${lang}: hl=${lang}`);
    assert.ok(html.startsWith(`<!doctype html>\n<html lang="${lang}" dir="${RTL.has(lang) ? 'rtl' : 'ltr'}">`), lang);
    const play = html.match(/<span class="video-play">(<svg[^>]*>)/)[1];
    assert.ok(play.includes('class="ic"') && !play.includes('flip'), `${lang}: the play mark does not turn`);
  }
  assert.ok(LUCIDE.play, 'the play mark is drawn from web/icons.js, no CDN');
  // The picture's box is kept before the picture arrives (16:9, and the image's own size); on a laptop
  // the hero's grid sets the video in its second column, which Arabic and Hebrew put on the left.
  const cssText = readFileSync(join(WEB_DIR, 'style.css'), 'utf8');
  assert.match(cssText, /\.video-thumb \{[^}]*aspect-ratio: 16 \/ 9;/);
  assert.match(cssText, /@media \(min-width: 1024px\) \{[\s\S]*?\.hero\.with-video \.video-open \{ grid-column: 2;/);
  const css = readFileSync(join(WEB_DIR, 'style.css'), 'utf8');
  const rules = [...css.matchAll(/[^{}]*\.video-[^{}]*\{[^}]*\}/g)].map((m) => m[0]);
  assert.ok(rules.length > 10);
  for (const r of rules) assert.ok(!/\b(left|right)\b|margin-left|margin-right|padding-left|padding-right/.test(r.slice(r.indexOf('{'))), r);
  // Nothing moves for a reader who asks for less motion: every transition and animation of the video
  // is inside prefers-reduced-motion: no-preference.
  const outside = css.replace(/@media \(prefers-reduced-motion: no-preference\) \{(?:[^{}]*\{[^{}]*\})*[^{}]*\}/g, '');
  for (const r of [...outside.matchAll(/[^{}]*\.video-[^{}]*\{[^}]*\}/g)].map((m) => m[0])) assert.ok(!/transition|animation/.test(r), r);
});

// ---- DERIVED -------------------------------------------------------------------------------------

/** The width and height a JPEG declares (its frame header). */
function jpegSize(bytes) {
  for (let at = 2; at < bytes.length;) {
    const marker = bytes.readUInt16BE(at);
    const length = bytes.readUInt16BE(at + 2);
    if (marker >= 0xffc0 && marker <= 0xffc3) return [bytes.readUInt16BE(at + 7), bytes.readUInt16BE(at + 5)];
    at += 2 + length;
  }
  return null;
}

test('DERIVED: the site serves the two pictures and no video file, each within its budget and at its declared size; the duration is one everywhere', () => {
  assert.deepEqual(VIDEO_FILES, [VIDEO.poster, VIDEO.thumb]);
  assert.deepEqual(readdirSync(join(WEB_DIR, 'video')).sort(), [...VIDEO_FILES].sort(), 'web/video/ holds the pictures only');
  assert.deepEqual([...FILES.keys()].filter((k) => k.startsWith('video/')).sort(), VIDEO_FILES.map((f) => `video/${f}`).sort());
  assert.ok(![...FILES.keys()].some((k) => /\.(mp4|webm|mov|vtt|srt)$/.test(k)), 'no video file on the site');
  const BUDGET = { [VIDEO.poster]: [120_000, [1280, 720]], [VIDEO.thumb]: [60_000, [768, 432]] };
  for (const f of VIDEO_FILES) {
    const bytes = readFileSync(join(WEB_DIR, 'video', f));
    assert.ok(FILES.get(`video/${f}`).equals(bytes), `${f}: served as it is`);
    assert.ok(bytes.length > 0 && bytes.length <= BUDGET[f][0], `${f}: ${bytes.length} bytes`);
    assert.deepEqual(jpegSize(bytes), BUDGET[f][1], f);
  }
  const manifest = JSON.parse(FILES.get('manifest.json').toString('utf8'));
  for (const f of VIDEO_FILES) assert.ok(manifest.files.some((x) => x.path === `video/${f}`), f);
  assert.equal(VIDEO.duration, `PT${Math.floor(VIDEO.seconds / 60)}M${VIDEO.seconds % 60}S`);
  assert.equal(videoOf(home('en')).duration, VIDEO.duration);
  assert.ok(FILES.get('sitemap.xml').toString('utf8').includes(`<video:duration>${VIDEO.seconds}</video:duration>`));
});

test('DERIVED: the poster is a frame where the counters have stopped, and shows the census\'s own figures', () => {
  const f = VIDEO.posterFrame;
  // The counters reach their values around 6.3 s; the opening scene ends at 7.13 s. A frame in
  // between, with a margin after the counters stop, never shows a figure on its way up (at 5.5 s
  // the share read 33.99%).
  assert.deepEqual([f.settled, f.sceneEnd], [6.3, 7.13]);
  assert.ok(f.at >= f.settled + 0.5 && f.at < f.sceneEnd, `${f.at} s`);
  const census = figures(loadCensus(), 'en');
  assert.deepEqual([f.btc, f.share, f.height], [census.levels.visible.btc, census.levels.visible.share, census.height], 'the poster shows the first counter of the home page');
});

test('DERIVED: the words pass each language\'s check, PRIVACY.md says what the page does, and nothing says what the kit keeps out', () => {
  const keys = Object.keys(load('en').video);
  assert.deepEqual(keys, ['watch', 'note', 'from', 'title', 'close', 'youtube']);
  for (const lang of LANGUAGES) {
    const dict = load(lang);
    assert.deepEqual(Object.keys(dict.video), keys, lang);
    assert.deepEqual(check(lang), [], lang);
    for (const text of [...keys.map((k) => dict.video[k]), dict.privacy.video]) assert.ok(!KEPT_OUT.test(text) && !TYPOGRAPHY.test(text), `${lang}: ${text}`);
    assert.ok(dict.video.watch.includes('BTC Migration Kit') && dict.video.title.includes('BTC Migration Kit'), lang);
    for (const text of [dict.video.from, dict.video.youtube, dict.privacy.video]) assert.ok(text.includes('YouTube'), `${lang}: ${text}`);
  }
  for (const text of [VIDEO.name, VIDEO.description]) assert.ok(!KEPT_OUT.test(text) && !CLAIMS.test(text) && !TYPOGRAPHY.test(text), text);
  assert.ok(VIDEO.name.length <= 100 && VIDEO.description.length <= 2048);
  const privacy = readFileSync(join(KIT_DIR, 'PRIVACY.md'), 'utf8').replace(/\s+/g, ' ');
  assert.ok(privacy.includes('the page asks YouTube for nothing until the visitor clicks the video') && privacy.includes('youtube-nocookie.com'));
  assert.ok(existsSync(join(KIT_DIR, 'scripts', 'ci.sh')));
  // The test runs where the continuous integration runs the site's tests.
  assert.match(readFileSync(join(KIT_DIR, 'scripts', 'ci.sh'), 'utf8'), /step_web\(\) \{\n\s+node web\/build\.mjs --check && node --test [^}]*web\/video\.test\.mjs[^}]*\n\}/);
});
