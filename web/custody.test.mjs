// The page for custodians (/custodians/, web/custody.mjs and renderCustody in web/build.mjs), the line
// under every page's footer that says who makes the kit (web/authors.mjs), and the download page's
// check of a file (the owner's words of 2026-12-13: "check the sum when you download, for your
// security, nothing more"). Built once in a temporary folder, no network:
//
//   node --test web/custody.test.mjs
//
// The page for custodians:
//   PASSING  it exists in the sixteen languages, in its language and direction, with its sections in
//            order (the hero, the problem, the seven steps with the app's pictures, build or adopt,
//            the evidence, the offer, who we are, the questions), the button that writes to the team
//            (mailto:contact@lockerprotocol.com) in its hero and its contact box; the header of every
//            page leads to it, and the home page names it under its counters;
//   BREAKING  a page that claims a client, a certification or an external audit made, or that names
//            the author of BIP 362 in other words than the owner's sentence (changed, missing, twice),
//            is refused, in a page as built from altered texts too;
//   NEUTRAL   the other pages are the pages built without the way to it (the header's button, the
//            home page's line), byte for byte; the download page's files, its sums and its pictures,
//            the census and the CSP stay as they were;
//   INVERSE  each figure of the page is its source: the census, the tests of the repository counted
//            another way, the vectors, the crates published, the audits' sentences and tests, the third
//            security audit's figures read from the sentences of the notes of 0.1.3, the day on
//            testnet4; the same figures in every language; each repository file it links exists;
//   DERIVED   no word the kit keeps out (em dash, emoji, quantum, promises, urgency, fear), in every
//            language; Arabic and Hebrew right to left, the review of BIP 362 left to right in
//            English; the layout's rules name no left or right side; its title, description, sitemap
//            and pictures within bounds; the main chain's proof linked only once it exists, which the
//            deploy checks. (Laid out in a browser at 1280 px and on a phone: web/smoke.mjs.)
//
// The line under the footer:
//   PASSING  every page, in the sixteen languages, ends with it, linked to the authors' site; the
//            page for custodians says who we are;
//   BREAKING  a line missing, twice, leading elsewhere, the authors' name in another spelling, or a
//            badge of the "powered by" kind, is refused;
//   NEUTRAL   the app (desktop/), the crates and the documentation name none of the authors'
//            products; the repository's check holds them so;
//   INVERSE  the line and the section "Who we are" name the same entity, at the same address;
//   DERIVED   the line is translated in each language, its name isolated in a right-to-left page, and
//            its styles name no side.
//
// The download page's check of a file:
//   PASSING  a section "Verify your download" with the sums, their link and the commands, then the
//            provenance GitHub attests, with its command; the first launch folded, closed;
//   BREAKING  "not signed", "unsigned", "not audited" on the page, or "audited", "signed" said of the
//            release, in any language, is refused;
//   NEUTRAL   the files' buttons, the sums' link and every command of before are still there;
//   INVERSE  the attestation command is the release notes', the "damaged" command the install guide's;
//   DERIVED   no warning box beside the buttons; the texts pass each language's checks.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, posix } from 'node:path';
import { HEADER_BUTTONS, KIT_DIR, SIGNING_POLICY, WEB_DIR, build, csp, custodyPath, custodyUrl, downloadPath, learnPath, pathOf, renderArticle, renderCustody, renderDownload, renderHub, renderNotFound, renderPage, tree, isPageFile } from './build.mjs';
import { ATTESTATION_COMMAND, AUDIT3, AUDITS, BIP362_REVIEW, CLAIMS, CONTACT, CUSTODY_SHOTS, LINKED_FILES, LINKS, MAILTO, MAINNET_MATRIX, MAINNET_PROOF, STEPS, TEAM, TESTNET4, audit3Sources, auditSources, checkLinks, ciTestFiles, claimFaults, kitFacts, linksToCheck, numbersIn, visibleText } from './custody.mjs';
import { ALLOWED_NAMES, AUTHORS, authorsFaults, footerLine, withoutAllowed } from './authors.mjs';
import { KEYS, LATEST, MINISIGN_COMMAND, RELEASE, SHOTS, SIGNATURES, SUMS, checkShots, linuxCommands, macosCommands, offeredFiles, releaseUrl, verifyCommands } from './download.mjs';
import { figures, loadCensus } from './census.mjs';
import { ARTICLES, BRAND, SEPARATOR, TITLE_MAX, DESCRIPTION_MAX, DESCRIPTION_MAX_EN, DESCRIPTION_MIN, widthOf } from './learn.mjs';
import { FEAR, LANGUAGES, QUANTUM, RTL, SAFETY, URGENCY, check, load } from './i18n/check.mjs';
import { NAMES, SIGNER_NAMES, TYPOGRAPHY, findings } from '../scripts/repo-checks.mjs';

const CENSUS = loadCensus();
let FILES;
let DIST;
test.before(() => {
  DIST = join(mkdtempSync(join(tmpdir(), 'bmk-web-custody-')), 'dist');
  build(DIST);
  FILES = tree(DIST);
});
test.after(() => rmSync(join(DIST, '..'), { recursive: true, force: true }));

const LEARN = readFileSync(join(WEB_DIR, 'learn.html'), 'utf8');
const TEMPLATE = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
const html = (name) => FILES.get(name).toString('utf8');
const custodyPage = (lang) => html(`${custodyPath(lang)}index.html`);
const downloadPage = (lang) => html(`${downloadPath(lang)}index.html`);
const unescaped = (s) => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const escaped = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const has = (faults, wanted) => assert.ok(faults.some((f) => (wanted instanceof RegExp ? wanted.test(f) : f === wanted)), `${wanted}: ${faults.join(' | ')}`);
const pages = () => [...FILES.keys()].filter((n) => isPageFile(n)).sort();
/** The authors' first word alone, built here so that this file does not carry it. */
const FIRST_WORD = ['Lo', 'cker'].join('');
/** The sections of the page, in order: each by its id or its first class. */
const SECTIONS = ['cu-hero', 'cu-problem', 'steps', 'build', 'evidence', 'offer', 'who', 'faq'];
const sectionsOf = (page) => [...page.matchAll(/<section class="(cu-[a-z]+)(?: (cu-[a-z]+))?"(?: id="([a-z]+)")?/g)].map(([, a, b, id]) => (a === 'cu-hero' ? a : id ?? b ?? a));
/** The numbers a page shows in <data> elements, in order. */
const dataOf = (s) => [...s.matchAll(/<data value="(\d+)">([^<]+)<\/data>/g)].map(([, v, shown]) => ({ value: Number(v), shown: unescaped(shown) }));
const digits = (s) => Number(String(s).replace(/[^\d]/g, ''));

// ---- The page for custodians: PASSING --------------------------------------------------------------

test('PASSING: the page for custodians exists in the sixteen languages, in its language and direction, with its sections in order, its seven steps and pictures, its six questions, and the button that writes to the team', () => {
  for (const lang of LANGUAGES) {
    const page = custodyPage(lang);
    const t = load(lang).custody;
    assert.ok(page.startsWith(`<!doctype html>\n<html lang="${lang}" dir="${RTL.has(lang) ? 'rtl' : 'ltr'}">`), lang);
    assert.equal(unescaped(page.match(/<title>(.*?)<\/title>/)[1]), `${t.title}${SEPARATOR}${BRAND}`, lang);
    assert.ok(page.includes(`<h1 id="cu-title">${escaped(t.h1)}</h1>`), `${lang}: its heading`);
    assert.deepEqual(sectionsOf(page), SECTIONS, lang);
    // The seven steps, each with its words and its picture, a file of the site at its size.
    const steps = [...page.matchAll(/<li class="cu-step" id="step-([a-z]+)">[\s\S]*?<h3>([^<]*)<\/h3>[\s\S]*?<img src="([^"]+)" width="(\d+)" height="(\d+)" alt="([^"]*)"/g)];
    assert.deepEqual(steps.map((m) => m[1]), STEPS.map((s) => s.key), lang);
    for (const [, key, title, src, w, h, alt] of steps) {
      const shot = CUSTODY_SHOTS.find((s) => s.step === key);
      assert.equal(unescaped(title), t[`step_${key}_title`], `${lang} ${key}`);
      assert.equal(posix.normalize(posix.join(custodyPath(lang), src)), `shots/${shot.file}`, `${lang} ${key}`);
      assert.deepEqual([Number(w), Number(h)], [shot.width, shot.height], `${lang} ${key}`);
      assert.equal(unescaped(alt), t.shot_alt.replace('{step}', t[`step_${key}_title`]), `${lang} ${key}`);
      assert.ok(FILES.has(`shots/${shot.file}`), shot.file);
    }
    // The six questions, the first one open.
    const faq = [...page.matchAll(/<details( open)?><summary>([^<]*)/g)];
    assert.deepEqual(faq.map((m) => unescaped(m[2]).trim()), [1, 2, 3, 4, 5, 6].map((i) => t[`faq_q${i}`]), lang);
    assert.deepEqual(faq.map((m) => Boolean(m[1])), [true, false, false, false, false, false], lang);
    // The button that writes to the team: in the hero, and in the contact box, the address shown.
    const mails = [...page.matchAll(/<a class="btn btn-primary cu-mail[^"]*" href="([^"]+)">[\s\S]*?<span>([^<]*)<\/span><\/a>/g)];
    assert.deepEqual(mails.map((m) => [unescaped(m[1]), unescaped(m[2])]), [[MAILTO, t.cta_pilot], [MAILTO, t.contact_button]], lang);
    assert.ok(MAILTO.startsWith(`mailto:${CONTACT}?`) && CONTACT === 'contact@lockerprotocol.com');
    assert.ok(page.includes(`<a href="mailto:${CONTACT}">${CONTACT}</a>`), `${lang}: the address`);
    // The offer: a pilot at no cost and a partnership, each with its three points.
    for (const k of ['pilot_title', 'pilot_1', 'pilot_2', 'pilot_3', 'partner_title', 'partner_1', 'partner_2', 'partner_3']) assert.ok(page.includes(escaped(t[k])), `${lang} ${k}`);
  }
  assert.equal(load('en').custody.contact_button, 'Talk to us / Start a pilot');
});

test('PASSING: every page\'s header leads to the page for custodians, in its own language, and the home page names it under its counters', () => {
  for (const name of pages()) {
    const page = html(name);
    const lang = page.match(/<html lang="([a-z]{2})"/)[1];
    for (const which of ['top-nav', 'menu-panel']) {
      const nav = page.match(new RegExp(`<nav class="${which}"[^>]*>([\\s\\S]*?)</nav>`))[1];
      const a = nav.match(/<a class="nav-custody" href="([^"]+)"( aria-current="page")?>([\s\S]*?)<\/a>/);
      assert.ok(a, `${name}: ${which}`);
      const to = name === '404.html' ? a[1].slice(1) : posix.normalize(posix.join(posix.dirname(name), a[1]));
      assert.equal(to, custodyPath(lang), `${name}: ${which}`);
      assert.ok(a[3].includes(`<span>${escaped(load(lang).custody.nav)}</span>`), `${name}: ${which}`);
      assert.equal(Boolean(a[2]), name === `${custodyPath(lang)}index.html`, `${name}: marked on its own page only`);
    }
  }
  for (const lang of LANGUAGES) {
    const home = html(`${pathOf(lang)}index.html`);
    const census = home.match(/<section class="census-top"[\s\S]*?<\/section>/)[0];
    const call = census.match(/<p class="cu-call">[\s\S]*?<span class="cu-call-text">([^<]*)<\/span><a class="how-link cu-call-link" href="([^"]+)">/);
    assert.ok(call, lang);
    assert.equal(unescaped(call[1]), load(lang).custody.home_text, lang);
    assert.equal(posix.normalize(posix.join(pathOf(lang) || '.', call[2])), custodyPath(lang), lang);
    // Under the counters, after their method: the figures still come first.
    assert.ok(census.indexOf('class="census-method"') < census.indexOf('class="cu-call"'), lang);
  }
});

// ---- BREAKING ----------------------------------------------------------------------------------------

test('BREAKING: a page that claims a client, a certification or an external audit made, or that names the author of BIP 362 in other words than the owner\'s sentence, is refused', () => {
  const page = custodyPage('en');
  for (const lang of LANGUAGES) assert.deepEqual(claimFaults(custodyPage(lang)), [], lang);
  const add = (text) => page.replace('</main>', `<p>${text}</p></main>`);
  for (const [text, what] of [
    ['Trusted by three banks.', 'a client'], ['Our clients migrate with it.', 'a client'], ['Used by a top-ten exchange.', 'a client'], ['In production at a custodian.', 'a client'],
    ['SOC 2 Type II certified.', 'a certification'], ['ISO 27001 for the kit.', 'a certification'], ['The kit is certified.', 'a certification'],
    ['Independently audited.', 'an external audit made'], ['Audited by a known firm.', 'an external audit made'], ['An external audit was completed.', 'an external audit made'], ['It passed an independent security audit.', 'an external audit made'],
  ]) has(claimFaults(add(text)), new RegExp(`^the page claims ${what}: `));
  // The author of BIP 362 in other words, the sentence changed, missing or twice.
  has(claimFaults(add('The author of BIP 362 endorsed the kit.')), /^the page names the author of BIP 362 in other words/);
  has(claimFaults(add("BIP 362's author uses it.")), /^the page names the author of BIP 362 in other words/);
  // The page writes "BIP" and its number with a space that cannot break (keepTogether).
  const asWritten = BIP362_REVIEW.replace('BIP 362', 'BIP\u00a0362');
  assert.ok(page.includes(asWritten));
  const changed = page.replace(asWritten, asWritten.replace('plans to merge', 'merged'));
  has(claimFaults(changed), 'the page says the review of BIP 362 0 times in its exact words, not once');
  has(claimFaults(changed), /^the page names the author of BIP 362 in other words/);
  has(claimFaults(page.replace(/<blockquote class="cu-review"[\s\S]*?<\/blockquote>/, '')), 'the page says the review of BIP 362 0 times in its exact words, not once');
  has(claimFaults(add(BIP362_REVIEW)), 'the page says the review of BIP 362 2 times in its exact words, not once');
  // From the texts: a language whose words claim a client or a certification builds a page refused.
  for (const [lang, key, text] of [['en', 'lead', ' Trusted by leading custodians.'], ['fr', 'audits_text', ' SOC 2.'], ['de', 'faq_a1', ' Audited by an external firm.']]) {
    const dict = structuredClone(load(lang));
    dict.custody[key] += text;
    const altered = custodyPage(lang).split(escaped(load(lang).custody[key])).join(escaped(dict.custody[key]));
    assert.notEqual(altered, custodyPage(lang), `${lang} ${key}`);
    assert.ok(claimFaults(altered).length > 0, `${lang} ${key}`);
  }
  // The claims are those the owner named, and nothing the page says honestly trips them.
  assert.deepEqual([...new Set(CLAIMS.map((c) => c.what))], ['a client', 'a certification', 'an external audit made']);
  // The page says how the kit is tested, and nothing about an external audit, made or not (the owner, 14/12).
  assert.ok(visibleText(page).includes(load('en').custody.faq_q3) && !/external audit|audited externally|not been audited|not yet audited/i.test(visibleText(page)));
});

// ---- NEUTRAL -------------------------------------------------------------------------------------------

test('NEUTRAL: without the way to the page for custodians, every other page is the page built without it, byte for byte; the download page\'s files, sums and pictures, the census and the CSP stay as they were', () => {
  const at = HEADER_BUTTONS.findIndex((b) => b.key === 'custody');
  const strip = (h) => h.replace(/<a class="nav-custody" href="[^"]*"(?: aria-current="page")?>[\s\S]*?<\/a>/g, '').replace(/\n<p class="cu-call">[\s\S]*?<\/p>/, '');
  const before = {};
  for (const lang of LANGUAGES) {
    before[lang] = [renderPage(lang, TEMPLATE, '00', '0.8.1'), renderDownload(lang, LEARN), renderHub(lang, LEARN), renderArticle(lang, LEARN, ARTICLES[5])];
  }
  before.nf = renderNotFound(LEARN);
  const [removed] = HEADER_BUTTONS.splice(at, 1);
  try {
    const bare = TEMPLATE.replace('{{custody_call}}\n', '');
    for (const lang of LANGUAGES) {
      const without = [renderPage(lang, bare, '00', '0.8.1'), renderDownload(lang, LEARN), renderHub(lang, LEARN), renderArticle(lang, LEARN, ARTICLES[5])];
      before[lang].forEach((h, i) => assert.equal(strip(h), without[i], `${lang} page ${i}`));
    }
    assert.equal(strip(before.nf), renderNotFound(LEARN), '404');
  } finally {
    HEADER_BUTTONS.splice(at, 0, removed);
  }
  assert.deepEqual(HEADER_BUTTONS.map((b) => b.key), ['check', 'learn', 'docs', 'custody', 'download']);
  // The download page: the eight files and the sums at the version it offers, its three pictures.
  const v = RELEASE.version;
  assert.deepEqual(offeredFiles(), [`btc-migration-kit_${v}_macos_universal.dmg`, `btc-migration-kit_${v}_windows_x64-setup.exe`, `btc-migration-kit_${v}_linux_amd64.AppImage`, `btc-migration-kit_${v}_linux_amd64.deb`,
    `bmk-${v}-aarch64-apple-darwin.tar.gz`, `bmk-${v}-x86_64-apple-darwin.tar.gz`, `bmk-${v}-x86_64-unknown-linux-gnu.tar.gz`, `bmk-${v}-x86_64-pc-windows-msvc.zip`, SUMS]);
  for (const lang of LANGUAGES) {
    const page = downloadPage(lang);
    const releases = [...page.matchAll(/<a [^>]*?href="([^"]+\/releases\/download\/[^"]+)"/g)].map((m) => m[1]).sort();
    assert.deepEqual(releases, [...offeredFiles(), ...SIGNATURES].map((f) => releaseUrl(f)).sort(), lang);
  }
  assert.deepEqual(checkShots(), []);
  for (const s of SHOTS) assert.ok(FILES.get(`shots/${s.file}`).equals(readFileSync(join(WEB_DIR, 'shots', s.file))), s.file);
  assert.equal(FILES.get('data/exposure-census.json').toString('utf8'), `${JSON.stringify(CENSUS, null, 2)}\n`);
  for (const name of pages()) assert.ok(html(name).includes(`<meta http-equiv="Content-Security-Policy" content="${csp()}">`), name);
  // The page for custodians runs no script of its own.
  for (const lang of LANGUAGES) assert.deepEqual([...custodyPage(lang).matchAll(/<script([^>]*)>/g)].map((m) => m[1].trim()), ['type="application/ld+json"', `type="module" src="${'../'.repeat(custodyPath(lang).split('/').filter(Boolean).length)}lang-offer.js"`], lang);
});

// ---- INVERSE -------------------------------------------------------------------------------------------

/** The tests of the repository, counted apart from web/custody.mjs: the files git knows, read by a
 * pattern of their own. */
function recount() {
  const files = execFileSync('git', ['-C', KIT_DIR, 'ls-files', '--cached', '--others', '--exclude-standard', '-z'], { encoding: 'utf8' }).split('\0').filter((f) => f && existsSync(join(KIT_DIR, f)));
  const read = (f) => readFileSync(join(KIT_DIR, f), 'utf8');
  const rust = files.filter((f) => /^(crates|desktop\/src-tauri)\/.*\.rs$/.test(f)).reduce((n, f) => n + read(f).split('\n').filter((l) => l.trim() === '#[test]').length, 0);
  const ci = read('scripts/ci.sh').split('\n').filter((l) => !l.trim().startsWith('#')).join('\n');
  const js = files.filter((f) => f.endsWith('.test.mjs') && ci.includes(f)).reduce((n, f) => n + read(f).split('\n').filter((l) => /^\s*test\(/.test(l)).length, 0);
  return { rust, js, total: rust + js, published: files.filter((f) => /^crates\/[^/]+\/Cargo\.toml$/.test(f) && read(f).split('\n').includes('publish = true')).length };
}

test('INVERSE: each figure of the page is its source: the census, the tests counted another way, the vectors, the crates, the audits\' sentences and tests, the day on testnet4, in every language', () => {
  const facts = kitFacts();
  const again = recount();
  assert.deepEqual([facts.tests.rust, facts.tests.js, facts.tests.total], [again.rust, again.js, again.total]);
  assert.equal(facts.crates, again.published);
  assert.deepEqual(ciTestFiles().sort(), [...new Set(readFileSync(join(KIT_DIR, 'scripts/ci.sh'), 'utf8').match(/[\w./-]+\.test\.mjs/g))].sort());
  const ref = JSON.parse(readFileSync(join(KIT_DIR, 'vectors/reference/test_vectors.json'), 'utf8'));
  assert.equal(facts.vectors.reference, 145);
  assert.equal(facts.vectors.reference, ref.script_vectors.length + ref.history_vectors.length + ref.classification_vectors.length + ref.extraction_vectors.length);
  assert.equal(facts.vectors.migration, JSON.parse(readFileSync(join(KIT_DIR, 'vectors/migration/migration-vectors-1.json'), 'utf8')).cases.length);
  // The audits: the registry is what their public sources say, recounted.
  const sources = auditSources();
  for (const a of AUDITS) {
    const s = sources.find((x) => x.key === a.key);
    assert.equal(s.missing, undefined, s.missing);
    assert.equal(s.figure, a.figure, a.key);
    if (a.key === 'security') assert.deepEqual([s.medium, s.low, a.medium + a.low], [a.medium, a.low, a.figure]);
  }
  assert.deepEqual(AUDITS.map((a) => a.figure), [67, 16, 6, 3]);
  // The third security audit: each figure the sentences of the notes of 0.1.3 state, recounted from them.
  const third = audit3Sources();
  for (const f of AUDIT3.figures) {
    const s = third.find((x) => x.key === f.key);
    assert.equal(s.missing, undefined, s.missing);
    assert.equal(s.figure, f.figure, f.key);
  }
  const defects = AUDIT3.figures.find((f) => f.key === 'defects');
  assert.deepEqual(third.find((s) => s.key === 'defects'), { key: 'defects', figure: defects.figure, critical: defects.critical, high: defects.high, fixed: [defects.critical, defects.high] });
  assert.equal(third.find((s) => s.key === 'funds').core, AUDIT3.core);
  assert.deepEqual(AUDIT3.figures.map((f) => f.figure), [208, 63, 3000]);
  assert.deepEqual([numbersIn('on 3,000 wallets that Bitcoin Core 32.1 judged'), numbersIn('63 found a defect: 2 critical, 16 high')], [[3000, 32.1], [63, 2, 16]]);
  // A sentence changed in the notes is named, and gives no figure.
  const moved = audit3Sources({ ...AUDIT3, figures: [{ ...AUDIT3.figures[0], sentences: ['Of its 209 verdicts, each held by a test'] }] });
  assert.deepEqual([moved[0].figure, moved[0].missing], [null, `${AUDIT3.source} no longer says "Of its 209 verdicts, each held by a test"`]);
  assert.ok(readFileSync(join(KIT_DIR, TESTNET4.source), 'utf8').replace(/\s+/g, ' ').includes(TESTNET4.sentence));
  for (const lang of LANGUAGES) {
    const page = custodyPage(lang);
    const f = figures(CENSUS, lang);
    const t = load(lang).custody;
    // The problem, in the census's figures as the language writes them.
    const problem = page.match(/<section class="cu-sec cu-problem"[\s\S]*?<\/section>/)[0];
    const h2 = problem.match(/<h2 id="cu-problem-title">([\s\S]*?)<\/h2>/)[1];
    assert.equal(unescaped(h2.replace(/<\/?bdi>/g, '')), t.problem_title.replace('{p}', f.levels.visible.share), lang);
    assert.equal(digits(f.levels.visible.share), Math.round((CENSUS.levels.visible.sats / CENSUS.total.sats) * 10000), lang);
    const lead = unescaped(problem.match(/<\/h2><p>([\s\S]*?)<\/p>/)[1].replace(/<\/?bdi>/g, ''));
    assert.equal(lead, t.problem_text.replace('{btc}', f.levels.visible.btc).replace('{height}', f.height).replace('{date}', f.date), lang);
    assert.equal(digits(f.levels.visible.btc), Math.round(CENSUS.levels.visible.sats / 1e8), lang);
    // The tiles: the tests, the vectors, the cases, the crates; then the four audits.
    const stats = dataOf(page.match(/<ul class="cu-stats">[\s\S]*?<\/ul>/)[0]);
    assert.deepEqual(stats.map((x) => x.value), [again.total, 145, facts.vectors.migration, again.published], lang);
    for (const x of stats) assert.equal(digits(x.shown), x.value, `${lang}: ${x.shown}`);
    const audits = dataOf(page.match(/<ul class="cu-audit-list">[\s\S]*?<\/ul>/)[0]);
    assert.deepEqual(audits.map((x) => x.value), sources.map((s) => s.figure), lang);
    const security = page.match(/<li class="cu-audit" data-audit="security">[\s\S]*?<p class="cu-audit-text">([\s\S]*?)<\/p>/)[1];
    assert.deepEqual([...security.matchAll(/<bdi>(\d+)<\/bdi>/g)].map((m) => Number(m[1])), [5, 11], lang);
    // The third security audit's three figures, its critical and high defects, its version of Bitcoin
    // Core and its day, before the four audits, and its notes linked.
    const audit3 = page.match(/<div class="cu-audits cu-audit3">[\s\S]*?<\/div>\n<div class="cu-audits">/)[0];
    const figures3 = dataOf(audit3.match(/<ul class="cu-audit-list cu-audit-three">[\s\S]*?<\/ul>/)[0]);
    assert.deepEqual(figures3.map((x) => x.value), third.map((s) => s.figure), lang);
    for (const x of figures3) assert.equal(digits(x.shown), x.value, `${lang}: ${x.shown}`);
    const defectsText = audit3.match(/<li class="cu-audit" data-audit="defects">[\s\S]*?<p class="cu-audit-text">([\s\S]*?)<\/p>/)[1];
    assert.deepEqual([...defectsText.matchAll(/<bdi>(\d+)<\/bdi>/g)].map((m) => Number(m[1])), [defects.critical, defects.high], lang);
    assert.ok(audit3.match(/<li class="cu-audit" data-audit="funds">[\s\S]*?<\/li>/)[0].includes(`<bdi>${AUDIT3.core}</bdi>`), lang);
    assert.ok(audit3.includes(`<h3>${escaped(t.audit3_title).replace('{date}', `<bdi>${escaped(new Intl.DateTimeFormat(lang === 'ar' ? 'ar-u-nu-latn' : lang, { dateStyle: 'long', timeZone: 'UTC' }).format(new Date(`${AUDIT3.date}T00:00:00Z`)))}</bdi>`)}</h3>`), lang);
    assert.ok(audit3.includes(`href="${LINKS.notes}"`) && page.includes(`href="${LINKS.audits}"`), lang);
    // The day on testnet4, and the reference vectors in the comparison.
    assert.ok(page.includes(`data-live="${MAINNET_PROOF.live}"`), lang);
    assert.ok(page.includes(`<bdi>${escaped(new Intl.DateTimeFormat(lang === 'ar' ? 'ar-u-nu-latn' : lang, { dateStyle: 'long', timeZone: 'UTC' }).format(new Date(`${TESTNET4.date}T00:00:00Z`)))}</bdi>`), lang);
  }
  // The same figures in every language.
  const all = LANGUAGES.map((l) => dataOf(custodyPage(l)).map((x) => x.value).join());
  assert.equal(new Set(all).size, 1);
  // The proof on the main chain: the app's version, the transaction and its block, as its page says.
  const proof = readFileSync(join(KIT_DIR, MAINNET_PROOF.source), 'utf8');
  for (const s of MAINNET_PROOF.sentences) assert.ok(proof.replace(/\s+/g, ' ').includes(s), s);
  assert.ok(proof.includes(`mempool.space/tx/${MAINNET_PROOF.txid}`) && MAINNET_PROOF.sentences.join(' ').includes(`version ${MAINNET_PROOF.version}`));
  assert.ok(MAINNET_PROOF.sentences.join(' ').includes(`block ${new Intl.NumberFormat('en').format(MAINNET_PROOF.height)}`));
  for (const lang of LANGUAGES) {
    const card = custodyPage(lang).match(/<li class="cu-proof cu-mainnet"[\s\S]*?<\/li>/)[0];
    assert.ok(card.includes(`<bdi>${escaped(new Intl.NumberFormat(lang === 'ar' ? 'ar-u-nu-latn' : lang).format(MAINNET_PROOF.height))}</bdi>`) && card.includes(`<bdi>${MAINNET_PROOF.version}</bdi>`), lang);
  }
  // Each file of the repository the page leads into exists, at the path its link names.
  for (const f of LINKED_FILES) assert.ok(existsSync(join(KIT_DIR, f)), f);
  assert.ok(SIGNING_POLICY.endsWith('/CODE-SIGNING-POLICY.md'));
  assert.ok(LINKS.notes.endsWith(`/${AUDIT3.source}`) && LINKS.audits.endsWith('/docs/release-notes-0.1.2.md') && LINKED_FILES.includes(AUDIT3.source));
});

// ---- DERIVED -------------------------------------------------------------------------------------------

test('DERIVED: the page\'s words keep out what the kit keeps out, in every language; Arabic and Hebrew run right to left, the review of BIP 362 left to right in English; its title, description, sitemap and pictures stay within bounds', () => {
  const SCRIPT = { ru: /\p{Script=Cyrillic}/u, ja: /\p{Script=Katakana}|\p{Script=Han}/u, ko: /\p{Script=Hangul}/u, zh: /\p{Script=Han}/u, ar: /\p{Script=Arabic}/u, he: /\p{Script=Hebrew}/u, hi: /\p{Script=Devanagari}/u };
  const en = load('en').custody;
  for (const lang of LANGUAGES) {
    assert.deepEqual(check(lang), [], lang);
    const t = load(lang).custody;
    assert.deepEqual(Object.keys(t), Object.keys(en), `${lang}: the keys of the master, in order`);
    for (const [k, v] of Object.entries(t)) {
      for (const re of [TYPOGRAPHY, QUANTUM, ...SAFETY, ...URGENCY, ...FEAR, NAMES]) assert.ok(!re.test(v), `${lang} custody.${k}: ${re}`);
      if (lang !== 'en' && !['contact_button'].includes(k) && SCRIPT[lang]) assert.ok(SCRIPT[lang].test(v.replace(/\{[a-z]+\}/g, '')), `${lang} custody.${k}: in its own script`);
    }
    if (lang !== 'en') for (const k of ['h1', 'lead', 'problem_title', 'steps_title', 'faq_a2', 'who_mounir']) assert.notEqual(t[k], en[k], `${lang} custody.${k}: translated`);
    const page = custodyPage(lang);
    const title = unescaped(page.match(/<title>(.*?)<\/title>/)[1]);
    const description = unescaped(page.match(/<meta name="description" content="([^"]*)">/)[1]);
    assert.ok(widthOf(title) <= TITLE_MAX, `${lang}: the title is ${widthOf(title)} wide`);
    const max = lang === 'en' ? DESCRIPTION_MAX_EN : DESCRIPTION_MAX;
    assert.ok(widthOf(description) >= DESCRIPTION_MIN && widthOf(description) <= max, `${lang}: the description is ${widthOf(description)} wide`);
    // The review of BIP 362, in English and left to right, in every language's page.
    assert.ok(page.includes(`<blockquote class="cu-review" lang="en" dir="ltr"><p>${escaped(BIP362_REVIEW).replace('BIP 362', 'BIP\u00a0362')}.</p></blockquote>`), lang);
    assert.ok(!TYPOGRAPHY.test(page.replace(/<script[\s\S]*?<\/script>/g, '')) && !QUANTUM.test(visibleText(page)), lang);
    // The commands, word by word (a line breaks between words only), read left to right in every page.
    const attest = page.match(/<li class="cu-proof">[\s\S]*?<pre><code><span class="cmd">([\s\S]*?)<\/span><\/code><\/pre>/)[1];
    assert.equal(unescaped(attest.replace(/<\/?span[^>]*>/g, '')), ATTESTATION_COMMAND, lang);
    assert.ok(attest.split('<span class="tok">').length - 1 === ATTESTATION_COMMAND.split(' ').length, lang);
  }
  // The sitemap: the page in every language, with its alternates.
  const xml = FILES.get('sitemap.xml').toString('utf8');
  for (const lang of LANGUAGES) assert.ok(xml.includes(`<loc>${custodyUrl(lang)}</loc>`), lang);
  // The pictures: WebP, at their size, light, served as they are, each a crop of the window's walk.
  assert.deepEqual(checkShots(CUSTODY_SHOTS), []);
  assert.deepEqual(CUSTODY_SHOTS.map((s) => s.step), STEPS.map((s) => s.key));
  for (const s of STEPS) assert.ok(existsSync(join(KIT_DIR, 'docs/guide/images/custodian', s.from)), s.from);
  const manifest = JSON.parse(FILES.get('manifest.json').toString('utf8'));
  for (const s of CUSTODY_SHOTS) assert.equal(manifest.files.find((f) => f.path === `shots/${s.file}`).sha256, s.sha256, s.file);
});

test('DERIVED: the layout\'s rules for the page, the footer\'s line and the download page\'s check name no left or right side; the main chain\'s proof is linked only once it exists, which the deploy checks', async () => {
  const css = readFileSync(join(WEB_DIR, 'style.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
  const OURS = /(^|[\s,])(\.cu-|\.foot-by|\.foot-project|\.dl-attest|\.first-launch)/;
  const PHYSICAL = /(^|[;{\s])(left|right|margin-left|margin-right|padding-left|padding-right|border-left|border-right|border-left-[a-z]+|border-right-[a-z]+)\s*:|text-align\s*:\s*(left|right)|float\s*:\s*(left|right)/;
  let rules = 0;
  for (const m of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    const [selector, body] = [m[1].trim(), m[2]];
    if (!OURS.test(selector)) continue;
    rules += 1;
    // What reads left to right in every language (code, the English review) may say so.
    if (/\.cu-cli pre|\.cu-proof pre|\.cu-review|\.cu-hero::before/.test(selector)) continue;
    assert.ok(!PHYSICAL.test(body), `${selector} names a side: ${body.trim().slice(0, 120)}`);
  }
  assert.ok(rules > 60, `${rules} rules`);
  assert.match(css, /\.cu-hero::before \{[^}]*left: 50%;[^}]*transform: translateX\(-50%\)/, 'the glow, centred, is the one physical side, and it is symmetric');
  // The proof's page exists (2026-12-14): the card links it, with the transaction and its block; the
  // download page says it under the pictures of the app. Unlinked, the card would say it comes next.
  assert.equal(MAINNET_PROOF.live, true);
  for (const lang of LANGUAGES) {
    const card = custodyPage(lang).match(/<li class="cu-proof cu-mainnet"[\s\S]*?<\/li>/)[0];
    assert.ok(card.includes(`href="${MAINNET_PROOF.url}"`) && card.includes(`<code class="txid">${MAINNET_PROOF.txid}</code>`), lang);
    const line = downloadPage(lang).match(/<p class="dl-proof">[\s\S]*?<\/p>/)?.[0] ?? '';
    assert.ok(line.includes(`href="${MAINNET_PROOF.url}"`) && line.includes(`<code class="txid">${MAINNET_PROOF.txid}</code>`), `${lang}: the download page`);
    // The same line links the matrix on the main network, where the pictures above it come from, with the version
    // it played; no placeholder is left.
    assert.ok(line.includes(`<a class="how-link" href="${MAINNET_MATRIX.url}">${escaped(load(lang).download.matrix_link)}</a>`), `${lang}: the matrix's link`);
    assert.ok(line.includes(`<bdi>${MAINNET_MATRIX.version}</bdi>`) && !/\{[a-z]+\}/.test(line), `${lang}: the matrix's version`);
  }
  // The matrix's page says the version it played and that the pictures come from its last migration in the window.
  const matrix = readFileSync(join(KIT_DIR, MAINNET_MATRIX.source), 'utf8').replace(/\s+/g, ' ');
  assert.ok(matrix.includes(`version ${MAINNET_MATRIX.version} moved real bitcoin`) && matrix.includes(MAINNET_MATRIX.sentence));
  assert.equal(MAINNET_MATRIX.url, `https://docs.btcmigrationkit.com/${MAINNET_MATRIX.source.split('/').pop().replace(/\.md$/, '')}`);
  // A language whose line drops the matrix's link is a fault of its translations.
  const fr = load('fr');
  const dropped = { ...fr, download: { ...fr.download, mainnet_text: fr.download.mainnet_text.replace('{matrix}', 'la matrice') } };
  assert.ok(check('fr', dropped).includes('fr: download.mainnet_text changes the placeholders'), check('fr', dropped).join('\n'));
  assert.deepEqual(linksToCheck(), [MAINNET_PROOF.url, MAINNET_MATRIX.url]);
  assert.deepEqual(linksToCheck({ ...MAINNET_PROOF, live: false }), []);
  // The deploy's check, with a stub of the network: a page that answers passes, a 404 or no answer stops it.
  const answers = { ok: async () => ({ status: 200 }), missing: async () => ({ status: 404 }), down: async () => { throw new Error('ENOTFOUND'); } };
  assert.deepEqual(await checkLinks([MAINNET_PROOF.url], answers.ok), []);
  assert.deepEqual(await checkLinks([MAINNET_PROOF.url], answers.missing), [`${MAINNET_PROOF.url} answers 404`]);
  assert.deepEqual(await checkLinks([MAINNET_PROOF.url], answers.down), [`${MAINNET_PROOF.url} does not answer (ENOTFOUND)`]);
  const pagesYml = readFileSync(join(KIT_DIR, '.github/workflows/pages.yml'), 'utf8');
  const [checkAt, buildAt] = ['- run: node web/custody.mjs --check-links\n', '- run: node web/build.mjs\n'].map((x) => pagesYml.indexOf(x));
  assert.ok(checkAt > 0 && checkAt < buildAt, 'the deploy checks the links before it builds');
});

// ---- The line under the footer ------------------------------------------------------------------------

test('PASSING: every page, in the sixteen languages, ends with the line that names the team, linked to its site; the page for custodians says who we are', () => {
  let n = 0;
  for (const name of pages()) {
    const page = html(name);
    const lang = page.match(/<html lang="([a-z]{2})"/)[1];
    assert.deepEqual(authorsFaults(page, { who: name.includes('custodians/') }), [], name);
    const line = page.match(/<div class="foot-by"><p>([\s\S]*?)<\/p><\/div>/)[1];
    const text = load(lang).footer.project;
    assert.equal(line, escaped(text).replace('{name}', `<a class="foot-project" href="${AUTHORS.url}"><bdi>${AUTHORS.project}</bdi></a>`), name);
    // After the footer's row, inside the footer.
    const foot = page.match(/<footer class="site-foot">[\s\S]*?<\/footer>/)[0];
    assert.ok(foot.indexOf('<div class="wrap">') < foot.indexOf('<div class="foot-by">'), name);
    n += 1;
  }
  assert.equal(n, (5 + ARTICLES.length) * LANGUAGES.length + 1);
  assert.equal(load('en').footer.project, 'An open-source project by the team behind {name}');
  // The footer credits the project; the section names it too, and its wallet once (2026-12-14).
  assert.deepEqual([AUTHORS.project, AUTHORS.wallet, AUTHORS.vault, AUTHORS.url], [`${FIRST_WORD} Protocol`, `${FIRST_WORD} Protocol Wallet`, `${FIRST_WORD} Vault`, 'https://lockerprotocol.com']);
  for (const lang of LANGUAGES) {
    const who = custodyPage(lang).match(/<section class="cu-sec cu-who"[\s\S]*?<\/section>/)[0];
    for (const p of TEAM) assert.ok(who.includes(`<h3>${escaped(p.name)}</h3>`), `${lang}: ${p.name}`);
    assert.deepEqual(TEAM.map((p) => p.name), ["Mounir R'Quiba", "Dounia R'Quiba"]);
    assert.ok(who.includes(`<bdi>${AUTHORS.vault}</bdi>`) && who.includes('Inescoin') && who.includes('2019'), lang);
    assert.equal(who.split(`<bdi>${AUTHORS.wallet}</bdi>`).length - 1, 1, `${lang}: the wallet named once`);
    assert.ok(who.includes(`<a class="cu-project" href="${AUTHORS.url}"><bdi>${AUTHORS.project}</bdi></a>`), `${lang}: the team of the project`);
  }
});

test('BREAKING: a page without the line, with it twice, leading elsewhere, naming the team in another spelling, or with a "powered by" badge, is refused', () => {
  const page = html('fr/download/index.html');
  const custody = custodyPage('en');
  assert.deepEqual(authorsFaults(page), []);
  const line = page.match(/ {2}<div class="foot-by">[\s\S]*?<\/div>\n/)[0];
  assert.deepEqual(authorsFaults(page.replace(line, '')), ['the footer has no line naming the team']);
  has(authorsFaults(page.replace(line, line + line)), 'the footer names the team twice');
  has(authorsFaults(page.replace(`href="${AUTHORS.url}"`, 'href="http://lockerprotocol.com"')), 'the footer line leads to http://lockerprotocol.com, not https://lockerprotocol.com');
  has(authorsFaults(page.replace(`href="${AUTHORS.url}"`, 'href="https://example.com"')), /^the footer line leads to https:\/\/example\.com/);
  // The first word alone, in the line or anywhere else of the page.
  has(authorsFaults(page.replace(`<bdi>${AUTHORS.project}</bdi>`, `<bdi>${FIRST_WORD}</bdi>`)), `the footer line names "${FIRST_WORD}", not "${AUTHORS.project}"`);
  has(authorsFaults(page.replace(`<bdi>${AUTHORS.project}</bdi>`, `<bdi>${AUTHORS.wallet}</bdi>`)), `the footer line names "${AUTHORS.wallet}", not "${AUTHORS.project}"`);
  has(authorsFaults(page.replace('</main>', `<p>${FIRST_WORD} app</p></main>`)), /^the page names the team otherwise than/);
  has(authorsFaults(page.replace('</main>', `<p>${FIRST_WORD} Wallet</p></main>`)), /^the page names the team otherwise than/);
  // A badge.
  has(authorsFaults(page.replace('</footer>', '<p>Powered by the team</p></footer>')), 'the page carries a "powered by" badge');
  has(authorsFaults(page.replace('</footer>', '<p>Propulsé par l\'équipe</p></footer>')), 'the page carries a "powered by" badge');
  // The section "Who we are": missing, or naming another entity than the footer's.
  has(authorsFaults(custody.replace(/<section class="cu-sec cu-who"[\s\S]*?<\/section>/, ''), { who: true }), 'the page has no section "Who we are"');
  has(authorsFaults(custody.replace(`<a class="cu-project" href="${AUTHORS.url}">`, '<a class="cu-project" href="https://example.org">'), { who: true }), `the section "Who we are" names ${AUTHORS.project} at https://example.org, not the footer's ${AUTHORS.project} at ${AUTHORS.url}`);
  has(authorsFaults(custody.replace('<h3>Dounia', `<h3>${AUTHORS.wallet} Dounia`), { who: true }), 'the section "Who we are" names the wallet 2 times, not once');
  // A text with the placeholder twice or without it cannot be written as the line.
  assert.throws(() => footerLine('A project by {name} and {name}'), /footer\.project must hold \{name\} once/);
  assert.throws(() => footerLine('A project'), /footer\.project must hold \{name\} once/);
});

test('NEUTRAL: the app, the crates and the documentation name none of the authors\' products but their offline signer, as one of the kit\'s signers (the owner\'s decision of 2026-12-14); the repository\'s check holds them so, and lets the site name the others from web/authors.mjs only', () => {
  const files = execFileSync('git', ['-C', KIT_DIR, 'ls-files', '--cached', '--others', '--exclude-standard', '-z'], { encoding: 'utf8' }).split('\0').filter((f) => f && existsSync(join(KIT_DIR, f)));
  // The offline signer's two spellings, each whole (scripts/repo-checks.mjs SIGNER_NAMES), taken out first: what
  // is left of a file names none of the authors' products.
  const left = (f) => readFileSync(join(KIT_DIR, f), 'utf8').replace(SIGNER_NAMES, '');
  const named = files.filter((f) => /\.(md|rs|toml|json|mjs|js|html|css|txt|ya?ml|sh|py)$/.test(f) && NAMES.test(left(f)));
  assert.deepEqual(named, ['web/authors.mjs']);
  // The repository's check reads the two spellings from that file: it carries no name of its own. The app carries
  // none either, in any spelling, but the signer's two.
  for (const f of files.filter((x) => x.startsWith('desktop/'))) {
    if (/\.(png|ico|icns|woff2|webp)$/.test(f)) continue;
    assert.ok(!new RegExp(FIRST_WORD, 'i').test(left(f)), `${f} names the team`);
  }
  assert.deepEqual(findings().filter((f) => f.startsWith('neutral:')), []);
  // The decision is the signer's name, whole, and its name on the command line: the first word alone, the project,
  // its wallet and any other spelling are still found.
  assert.equal(SIGNER_NAMES.source, `\\b${FIRST_WORD}\\s+Vault\\b|\\b${FIRST_WORD.toLowerCase()}-vault\\b`);
  for (const text of [FIRST_WORD, AUTHORS.project, AUTHORS.wallet, `${FIRST_WORD} Wallet`, `${FIRST_WORD.toLowerCase()} vault`, `${FIRST_WORD}-Vault`, `${FIRST_WORD} Vaults`]) {
    assert.ok(NAMES.test(text.replace(SIGNER_NAMES, '')), text);
  }
  assert.equal(`${AUTHORS.vault} signs it, with --signer ${AUTHORS.vault.toLowerCase().replace(' ', '-')}.`.replace(SIGNER_NAMES, '').match(NAMES), null);
  // The same check, given the name elsewhere, or in another spelling in web/authors.mjs, finds it.
  assert.deepEqual(ALLOWED_NAMES, [`${FIRST_WORD} Protocol Wallet`, `${FIRST_WORD} Vault`, `${FIRST_WORD} Protocol`]);
  assert.equal(withoutAllowed(`A ${AUTHORS.wallet} line, a ${AUTHORS.vault} word, the ${AUTHORS.project} team.`).match(NAMES), null);
  assert.ok(NAMES.test(withoutAllowed(`${FIRST_WORD} Wallet`)));
});

test('INVERSE: the footer\'s line and the section "Who we are" name the same entity, at the same address', () => {
  for (const lang of LANGUAGES) {
    const page = custodyPage(lang);
    const foot = page.match(/<a class="foot-project" href="([^"]+)"><bdi>([^<]+)<\/bdi><\/a>/);
    const who = page.match(/<a class="cu-project" href="([^"]+)"><bdi>([^<]+)<\/bdi><\/a>/);
    assert.deepEqual([who[1], who[2]], [foot[1], foot[2]], lang);
    assert.deepEqual([foot[1], foot[2]], [AUTHORS.url, AUTHORS.project], lang);
  }
});

test('DERIVED: the footer\'s line is translated in each language, its name isolated in a right-to-left page; it holds no em dash, no emoji, no badge', () => {
  const en = load('en').footer.project;
  for (const lang of LANGUAGES) {
    const text = load(lang).footer.project;
    assert.equal(text.split('{name}').length, 2, lang);
    if (lang !== 'en') assert.notEqual(text, en, `${lang}: translated`);
    assert.ok(!TYPOGRAPHY.test(text) && !NAMES.test(text), lang);
    const page = html(`${pathOf(lang)}index.html`);
    assert.equal(/<html lang="[a-z]{2}" dir="rtl">/.test(page), RTL.has(lang), lang);
    assert.ok(page.includes(`<bdi>${AUTHORS.project}</bdi>`), lang);
  }
});

// ---- The download page's check of a file -------------------------------------------------------------

/** Words the download page never says of the release, in its sixteen languages: not signed, unsigned,
 * not audited, audited, and the app or its files said to be signed or code-signed. What it may say:
 * SHA256SUMS is signed by the maintainer's keys (from 0.1.2). */
const NOT_SIGNED = [
  /\bnot (yet )?(code-)?signed\b|\bunsigned\b|\b(not (yet )?(been )?)?audited\b|\baudits?\b|\bcode-?sign(ed|ing)\b|\b(app|application|binar(y|ies)|files?|release|version|builds?|installers?|it|they)\s+(is|are|was|were|has been|have been)\s+(now\s+)?signed\b|\bsigned (releases?|versions?|apps?|applications?|builds?|binar(y|ies)|installers?)\b/i,
  /pas (encore )?signée?s?|non signée?s?|audit/i, /no (está )?firmad|sin firma|auditor[ií]a|auditad/i, /não (está )?assinad|sem assinatura|auditori|auditad/i, /nicht signiert|unsigniert|Audit|auditiert/i,
  /non (ancora )?firmat|audit/i, /не подписан|аудит/i, /imzalanmamış|imzasız|denetim|denetlen/i, /belum ditandatangani|tidak ditandatangani|audit/i, /chưa (được )?ký|chưa có chữ ký|không có chữ ký|kiểm toán/i,
  /署名されていない|未署名|監査/, /서명되지 않|감사/, /未签名|未簽名|没有签名|审计|審計/, /غير موقّع|غير موقع|لم يُوقَّع|لم يوقع|تدقيق/, /לא חתום|אינו חתום|ביקורת/, /हस्ताक्षरित नहीं|बिना हस्ताक्षर|ऑडिट/,
];
/** What a download page must not say: each fault named. Read in its main content, outside the band. */
function downloadFaults(page) {
  const faults = [];
  // The custodian mode's card and the command line's programs name its audit log, a feature: they are read apart.
  const main = page.match(/<main[^>]*>([\s\S]*?)<\/main>/)[1].replace(/<section class="census-band[\s\S]*?<\/section>/, '')
    .replace(/<article class="use">(?:(?!<\/article>)[\s\S])*?<b lang="en" dir="ltr">Custodian mode<\/b>[\s\S]*?<\/article>/, '')
    .replace(/<ul class="programs">[\s\S]*?<\/ul>/, '');
  const text = visibleText(main);
  for (const re of NOT_SIGNED) {
    const m = text.match(re);
    if (m) faults.push(`the download page says "${m[0]}"`);
  }
  if (/class="move-note"|<aside class="first"/.test(main)) faults.push('the download page has a warning box beside its buttons');
  const verify = main.match(/<section class="dl-sec" id="verify"[\s\S]*?<\/section>/)?.[0] ?? '';
  if (!verify) faults.push('the download page has no section to verify a download');
  if (!verify.includes(`<span class="cmd">${escaped(ATTESTATION_COMMAND)}</span>`)) faults.push('the download page has no attestation command');
  if (!verify.includes(`<span class="cmd">${escaped(MINISIGN_COMMAND)}</span>`)) faults.push('the download page has no command to check the signed sums');
  const launch = verify.match(/<details class="first-launch"( open)?><summary>/);
  if (!launch) faults.push('the download page has no folded first launch');
  else if (launch[1]) faults.push('the first launch is open by default');
  return faults;
}

test('PASSING: the download page holds a section to verify a download (the sums, their link, the commands, then the provenance GitHub attests and its command) and the first launch folded, closed, in the sixteen languages', () => {
  for (const lang of LANGUAGES) {
    const page = downloadPage(lang);
    const d = load(lang).download;
    assert.deepEqual(downloadFaults(page), [], lang);
    const verify = page.match(/<section class="dl-sec" id="verify"[\s\S]*?<\/section>/)[0];
    assert.ok(verify.includes(`<h2 id="verify-title">${escaped(d.verify_title)}</h2>`) && verify.includes(`<p>${escaped(d.verify_text)}</p>`), lang);
    const order = [`href="${releaseUrl(SUMS)}"`, '<div class="cmd-cards">', '<div class="dl-attest">', '<div class="dl-attest dl-minisign">', '<details class="first-launch">'].map((x) => verify.indexOf(x));
    assert.ok(order.every((x, i) => x > 0 && (i === 0 || x > order[i - 1])), `${lang}: the sums, the commands, the provenance, the signed sums, the first launch: ${order}`);
    // The sums signed by the maintainer's two keys: the command, each signature of the version, the keys.
    const minisign = verify.match(/<div class="dl-attest dl-minisign">[\s\S]*?<\/ul><\/div><\/div>/)[0];
    assert.ok(minisign.includes(`<p>${escaped(d.minisign_text)}</p>`) && minisign.includes(`<span class="cmd">${escaped(MINISIGN_COMMAND)}</span>`), lang);
    assert.deepEqual([...minisign.matchAll(/<a class="btn btn-secondary btn-sm (?:sig|keys)-get" href="([^"]+)">/g)].map((m) => m[1]), [...SIGNATURES.map((f) => releaseUrl(f)), KEYS], lang);
    assert.ok(verify.includes(`<p>${escaped(d.provenance_text)}</p>`), lang);
    const launch = verify.match(/<details class="first-launch"><summary>[\s\S]*?<span>([^<]*)<\/span>[\s\S]*?<\/summary>([\s\S]*?)<\/details>/);
    assert.equal(unescaped(launch[1]), d.launch_title, lang);
    for (const k of ['launch_text', 'launch_macos', 'launch_windows', 'launch_linux']) assert.ok(launch[2].includes(escaped(d[k])), `${lang} ${k}`);
  }
  assert.equal(load('en').download.verify_title, 'Verify your download');
  assert.match(load('en').download.verify_text, /^For your security, check the SHA-256 sum of your file\./);
  assert.match(load('en').download.launch_text, /^macOS or Windows may ask you to confirm the first time you open the app\.$/);
});

test('BREAKING: a download page that says the release is not signed, unsigned or not audited, or that it is signed or audited, in any language, is refused; so is a warning box or the first launch open', () => {
  const page = downloadPage('en');
  const add = (text) => page.replace('<h2 id="verify-title">', `<p>${text}</p><h2 id="verify-title">`);
  for (const text of ['This version is not signed yet.', 'An unsigned app.', 'It has not been audited yet.', 'The kit is audited.', 'This release is signed.', 'Signed builds for every system.', 'The files are signed by Apple.', 'The app is signed.', 'The app is code-signed.', 'An audit was made.']) has(downloadFaults(add(text)), /^the download page says /);
  // What the page may say: the sums are signed by the maintainer's keys.
  assert.deepEqual(downloadFaults(add("SHA256SUMS is signed by the maintainer's keys.")), []);
  assert.deepEqual(downloadFaults(add("SHA256SUMS is itself signed by the maintainer's two keys, published in the repository.")), []);
  has(downloadFaults(page.replace(/<div class="dl-attest dl-minisign">[\s\S]*?<\/ul><\/div><\/div>/, '')), 'the download page has no command to check the signed sums');
  for (const [lang, text] of [['fr', "Elle n'est pas encore signée."], ['de', 'Nicht signiert.'], ['ru', 'Файл не подписан.'], ['ja', '未署名です。'], ['zh', '尚未审计。'], ['ar', 'لم يُوقَّع بعد.'], ['he', 'הקובץ לא חתום.'], ['hi', 'अभी ऑडिट नहीं हुआ।']]) {
    const p = downloadPage(lang);
    has(downloadFaults(p.replace('<h2 id="verify-title">', `<p>${text}</p><h2 id="verify-title">`)), /^the download page says /);
  }
  has(downloadFaults(page.replace('<section class="dl-sec" id="get"', '<p class="move-note">x</p><section class="dl-sec" id="get"')), 'the download page has a warning box beside its buttons');
  has(downloadFaults(page.replace('<details class="first-launch">', '<details class="first-launch" open>')), 'the first launch is open by default');
  has(downloadFaults(page.replace(/<div class="dl-attest">[\s\S]*?<\/div><\/div>/, '')), 'the download page has no attestation command');
  // The texts that said it are gone from every language, and the page of 0.1.2 as it was is refused.
  for (const lang of LANGUAGES) for (const k of ['status', 'first_title', 'first_text', 'verify_limit']) assert.equal(load(lang).download[k], undefined, `${lang} download.${k}`);
  const before = add('It is not signed yet and has not been audited yet: check its SHA-256 sum before you open it.');
  assert.ok(downloadFaults(before).length >= 2);
});

test('NEUTRAL: the download page keeps the files\' buttons, the sums\' link and every command of before, in every language', () => {
  for (const lang of LANGUAGES) {
    const page = downloadPage(lang);
    const cmds = [...page.matchAll(/<span class="cmd">(.*?)<\/span>/g)].map((m) => unescaped(m[1]));
    assert.deepEqual(cmds, [...verifyCommands().macos, ...verifyCommands().linux, ...verifyCommands().windows, ATTESTATION_COMMAND, MINISIGN_COMMAND, ...macosCommands(), ...linuxCommands()], lang);
    assert.equal([...page.matchAll(new RegExp(`href="${releaseUrl(SUMS).replace(/[.]/g, '\\.')}"`, 'g'))].length, 1, lang);
    assert.equal([...page.matchAll(new RegExp(`href="${LATEST}"`, 'g'))].length, 2, lang);
  }
});

test('INVERSE: the attestation command is the release notes\', the signatures and their command the release guide\'s and the keys\', and the "damaged" command the install guide\'s', () => {
  const notes = readFileSync(join(KIT_DIR, `docs/release-notes-${RELEASE.version}.md`), 'utf8');
  assert.ok(notes.includes(`\`${ATTESTATION_COMMAND}\``), 'the release notes give the same command');
  const releasing = readFileSync(join(KIT_DIR, 'docs/RELEASING.md'), 'utf8');
  assert.ok(releasing.includes(MINISIGN_COMMAND), 'docs/RELEASING.md checks the sums the same way');
  const keys = readFileSync(join(KIT_DIR, 'keys/README.md'), 'utf8');
  for (const f of SIGNATURES) assert.ok(keys.includes(`\`${f}\``), f);
  assert.ok(keys.includes('0.1.2 is the first release signed') && KEYS.endsWith('/tree/main/keys'));
  const install = readFileSync(join(KIT_DIR, 'docs/guide/install.md'), 'utf8');
  for (const c of macosCommands()) assert.ok(install.includes(c), c);
  assert.match(load('en').download.launch_macos, /damaged and can't be opened/);
});

test('DERIVED: the download page\'s new texts are translated and pass each language\'s checks, with no "the warning is right"', () => {
  const en = load('en').download;
  for (const lang of LANGUAGES) {
    const d = load(lang).download;
    assert.deepEqual(check(lang), [], lang);
    for (const k of ['verify_title', 'verify_text', 'provenance_text', 'launch_title', 'launch_text', 'launch_macos', 'launch_windows']) {
      if (lang !== 'en') assert.notEqual(d[k], en[k], `${lang} download.${k}: translated`);
      assert.ok(!/warning is right|unsigned|not signed/i.test(d[k]), `${lang} download.${k}`);
    }
    assert.ok(d.verify_text.includes(SUMS), `${lang}: the text names the file`);
  }
});
