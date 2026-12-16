// The address-check site (lots W1 and W3), held to the kit's module, to its sixteen languages and to
// its own rules. Run after `node wasm/build.mjs`:
//
//   node --test web/page.test.mjs
//
//   PASSING  offline, a Taproot key is visible and a hash needs the chain; facts read from a (fake)
//            Esplora are accepted by the module, and an address whose key another checked address's
//            spend published comes out visible; every language's page is built, in its language, with
//            its address, its alternates and its structured data; every article of the learn pages
//            is complete and built in the sixteen languages, the home page lists six of them, the 404
//            page answers in the sixteen; an address of another network is named;
//   BREAKING  a server that fails, answers too much, answers another shape or whose tip moves gives no
//            facts; a private key is refused unrepeated; a template asking for a text no language has,
//            and a language missing a text, are refused; an altered copy of an article or of the
//            registry is refused, and so is a text that presses the reader to hurry, in any language;
//            a near miss of another network's address is not named;
//   NEUTRAL   two builds are identical; every page carries the same CSP, which opens the listed servers
//            only; the offline rows are computed without any fetch; the tool page is the same with
//            or without the learn pages, but for their section and their link; a Bitcoin address is
//            never named as another network's;
//   INVERSE  the same hash says "check on the chain" offline and "not known" after a reading that shows
//            nothing; plurals follow each language's rules; right to left for Arabic and Hebrew only;
//            every page links to the fifteen others and marks itself; an article's alternates and
//            language menu lead to the same article in each language; every internal link resolves
//            and no article is an orphan;
//   DERIVED   the sitemap names every page with every alternate; no page loads anything from another
//            origin; no file says a name or a word the kit keeps out; every language passes its check;
//            titles and descriptions stay within bounds in every script; in the text a page shows,
//            BIP keeps its number on its line; the hashes the other-network names rest on match their
//            references.
//
// The download page (web/download.mjs, web/download.js), in the same five families:
//
//   PASSING  it is built in the sixteen languages, in its language, with a button for each file of the
//            release, the commands that check them and the pictures of the app; every page's menu,
//            and the home page's section on the move, lead to it; its script tells macOS, Windows and
//            Linux apart and marks that system's card;
//   BREAKING  a file name off the convention, a picture missing, altered, too heavy, of another size or
//            not WebP, a phone, a tablet or a Chromebook, a text missing or making a promise, are
//            refused;
//   NEUTRAL   it carries the site's CSP, unchanged, loads only the site's files, runs only its own
//            script, which reads nothing and sends nothing;
//   INVERSE  it names itself in every language, as its alternates, its language menu and the menu of
//            every page; the same files in the same order in every language, right to left for Arabic
//            and Hebrew only;
//   DERIVED   the sitemap names it in every language with the release's date; the version it offers
//            is not older than the kit's; its links out lead to the release, the documentation and
//            the code only; its title and description stay within bounds; the manifest hashes its
//            pictures.
//
// Its link to SHA256SUMS (0.1.1 said "Download SHA256SUMS" and linked only the release's page):
//
//   PASSING  the page links the sums of its release, once, where it says to download them, before
//            the commands that read them, in the sixteen languages;
//   BREAKING  a page without that link, as 0.1.1 was, or with the sums of another version or of the
//            latest release, is refused;
//   NEUTRAL   the eight files' buttons and names, the links to the release's page and the commands
//            stay as they were;
//   INVERSE  from the link back to the file: the sums the release workflow writes over the eight
//            files the page offers, the same link in every language;
//   DERIVED   every file the page offers, the sums included, has its own link at the page's version.
//
// The exposure counters (web/census.mjs, web/data/exposure-census.json), at the head of the home page,
// and the band of the first one that opens the download page (every page's header and figures are held
// in web/header.test.mjs):
//
//   PASSING  the three counters of the file on the home page, in the sixteen languages, with the block,
//            its date and the source; the band of the download page;
//   BREAKING  a census whose levels do not add up, of another network, under a closed licence, without
//            a source or with a count that is not whole is refused and stops the build; a text of fear
//            (vulnerable, at risk) is refused in any language;
//   NEUTRAL   another census changes the counters' section and the band only: the address check, its
//            script, its data and the CSP stay as they are; no script reads the figures;
//   INVERSE  from the file to the pages and from the pages back to the file: the same values;
//   DERIVED   the totals and the shares hold, each language writes the numbers its own way, the source
//            and the date are always shown, the file served is the file read.
//
// A paste read as a whole (web/model.js, pasteIsSecret; web/app.js reads it before its lines):
//
//   PASSING  a recovery phrase written one word per line (numbered or not, CRLF, capitals) is named a
//            secret;
//   BREAKING  the page refuses it as one secret and adds none of its lines (web/app.js, and the walk in
//            web/smoke.mjs);
//   NEUTRAL   a list of addresses, a list with faults, a single line and words that are no phrase are
//            read line by line as before;
//   INVERSE  the phrase across lines and on one line get the same refusal;
//   DERIVED   nothing of the paste is repeated: the refusal holds no word of it, and neither does what
//            the module said.
//
// A trap of the WebAssembly module (BMK-SURF-19; web/model.js, isModuleTrap and guardTraps; web/app.js and
// web/bip362.js, moduleLost):
//
//   PASSING  a refusal the module returns (a JavaScript Error) leaves the module in use and is still
//            said as before;
//   BREAKING  a trap (WebAssembly.RuntimeError) puts the module out of use and goes on to the caller,
//            never said as "not an address";
//   NEUTRAL   a call that returns is returned unchanged, the module left in use;
//   INVERSE  the /bip-362/ page reads its text the same way: a trap is not refused as "not a script";
//   DERIVED   both pages call the module only through guarded exports, and putting it out of use stops
//            the adding and the check until the page is reloaded.
//
// The link to the code signing policy (CODE-SIGNING-POLICY.md, SIGNING_POLICY in web/build.mjs), in
// the footer every page shares, at the end of its license line:
//
//   PASSING  the home page, the download page and the list of articles link it, once, named in their
//            language, in the sixteen languages; so do every article and the 404 page;
//   BREAKING  a page without the link, with a link to anything else (the repository, another file,
//            another branch, a fork, another host, plain HTTP), with it twice, outside the footer or
//            named in another language, is refused; a language without its text is refused;
//   NEUTRAL   the link changes the footer only: without it each page is the page as it was, byte for
//            byte; the eight files' links, the sums' link, the counters and the CSP stay as they were;
//   INVERSE  from the link back to the file: CODE-SIGNING-POLICY.md, tracked at the root of the
//            repository the link leads into, titled with the link's words, covering the files the
//            download page offers; one address from the sixteen languages;
//   DERIVED   the sixteen languages have the text, each its own, in its own script, with no word the
//            kit keeps out; no page and no file of the site names SignPath.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, posix } from 'node:path';
import { createHash, randomBytes } from 'node:crypto';
import { KIT_DIR, ORGANIZATION, REPO, SIGNING_POLICY, SITE, WEB_DIR, bipUrl, build, csp, custodyUrl, downloadPath, downloadUrl, learnPath, learnUrl, pathOf, renderArticle, renderDownload, renderHub, renderPage, tree, urlOf } from './build.mjs';
import { CONVENTION, DOCS, DOCS_ON_GITHUB, KEYS, LATEST, MINISIGN_COMMAND, PROGRAMS, RELEASE, SHOTS, SHOT_MAX_BYTES, SIGNATURES, SUMS, appFiles, checkShots, cliFiles, compareVersions, linuxCommands, macosCommands, offeredFiles, releaseUrl, verifyCommands, webpSize } from './download.mjs';
import { markSystem, systemOf } from './download.js';
import { CENSUS_FILE, LEVELS, checkCensus, figures, labelOf, loadCensus } from './census.mjs';
import { ARTICLES, BRAND, DESCRIPTION_MAX, DESCRIPTION_MAX_EN, DESCRIPTION_MIN, HOME_ARTICLES, SEPARATOR, TITLE_MAX, checkLearn, checkRegistry, plainOf, widthOf } from './learn.mjs';
import { AUTHORS, withoutAllowed } from './authors.mjs';
import { BIP_DATE } from './bip362.mjs';
import { ATTESTATION_COMMAND, CUSTODY_DATE, MAINNET_MATRIX, MAINNET_PROOF } from './custody.mjs';
import { NAMES as CHAIN_NAMES, base58Decode, bech32Decode, crc16, keccak256, otherChainOf, sha256 } from './other-chains.js';
import { LUCIDE, iconSvg } from './icons.js';
import { FactsUnreadable, esploraFacts } from './esplora-facts.js';
import { CANDIDATES, EXCLUDED, ORIGIN, asBrowser, judge } from './servers.mjs';
import { FEAR, LANGUAGES, QUANTUM, RTL, SAFETY, URGENCY, check, load, loadLearn, single } from './i18n/check.mjs';
import { SERVERS, chainRows, counts, emptyFacts, fill, groupOf, guardTraps, isModuleTrap, offlineRows, isolate, pasteIsSecret, pasteLines, plural, readAddress, refusalShort, refusalText, serverOrigins, typeOf } from './model.js';
import { readInput } from './bip362-model.js';
import { CLAIMS, NAMES, TYPOGRAPHY, kitVersion } from '../scripts/repo-checks.mjs';

const PKG = join(KIT_DIR, 'wasm', 'pkg');
const glue = await import(join(PKG, 'bmk_wasm.js'));
glue.initSync({ module: readFileSync(join(PKG, 'bmk_wasm_bg.wasm')) });
const { classify_address, parse_addresses, scan_address_list } = glue;

const EXAMPLE = JSON.parse(readFileSync(join(KIT_DIR, 'examples', 'regtest-facts.json'), 'utf8'));
const SPEND = EXAMPLE.transactions[0]; // spends the P2PKH of key hash 751e..., publishing the key
const P2PKH = 'mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r'; // that P2PKH, on regtest
const P2WPKH = 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080'; // the P2WPKH of the same key hash
const P2TR = 'bcrt1pjvtc2mkj9vmfneuj7w9dsqle70a040ms5tyfswhhz4vjyskznj5q9yg9s8';
const TIP = { height: 300, hash: '00'.repeat(31) + '2c' };
const BASE = 'https://esplora.test/api';

/** A fake Esplora: the P2PKH was spent once (by SPEND), the P2WPKH never used. */
function world(overrides = {}) {
  const spk = SPEND.prevout_scripts[0];
  const routes = {
    'blocks/tip/hash': TIP.hash,
    [`block/${TIP.hash}`]: JSON.stringify({ id: TIP.hash, height: TIP.height }),
    // Since 0.1.3 the reader asks the block the chain holds at the tip's height, as the kit's sources do.
    [`block-height/${TIP.height}`]: TIP.hash,
    [`address/${P2PKH}`]: JSON.stringify({ chain_stats: { tx_count: 2, funded_txo_count: 1, spent_txo_count: 1 } }),
    [`address/${P2PKH}/utxo`]: '[]',
    [`address/${P2PKH}/txs/chain`]: JSON.stringify([
      { txid: SPEND.txid, status: { confirmed: true, block_height: SPEND.height }, vin: [{ prevout: { scriptpubkey: spk } }] },
    ]),
    [`tx/${SPEND.txid}/hex`]: SPEND.hex,
    [`address/${P2WPKH}`]: JSON.stringify({ chain_stats: { tx_count: 0, funded_txo_count: 0, spent_txo_count: 0 } }),
    [`address/${P2WPKH}/utxo`]: '[]',
    ...overrides,
  };
  const asked = [];
  const fetchFn = async (url) => {
    asked.push(url);
    const body = routes[url.slice(BASE.length + 1)];
    const value = typeof body === 'function' ? body() : body;
    if (value === undefined) return { ok: false, status: 404, text: async () => '' };
    if (value instanceof Error) throw value;
    if (typeof value === 'object') return { ok: false, status: value.status, text: async () => 'Too many unspent outputs' };
    return { ok: true, status: 200, text: async () => value };
  };
  return { fetchFn, asked };
}

const itemsOf = (list) => JSON.parse(parse_addresses(list.join('\n'), 'regtest')).map((e) => ({ address: e.address, type: typeOf(e.script_pubkey) }));
const read = (fetchFn, entries) => esploraFacts({ fetchFn, base: BASE, network: 'regtest', entries, readAt: '2026-12-11T00:00:00Z' });

let SITE_DIR;
let FILES;
test.before(() => {
  SITE_DIR = join(mkdtempSync(join(tmpdir(), 'bmk-web-test-')), 'dist');
  build(SITE_DIR);
  FILES = tree(SITE_DIR);
});
test.after(() => rmSync(join(SITE_DIR, '..'), { recursive: true, force: true }));
const page = (lang) => FILES.get(join(pathOf(lang), 'index.html')).toString('utf8');
const pageData = (lang) => JSON.parse(page(lang).match(/<script type="application\/json" id="page-data">(.*?)<\/script>/s)[1]);
const escaped = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
/** A text as the body of a page shows it: escaped, BIP joined to its number (build.mjs, keepTogether). */
const shown = (s) => escaped(s).replace(/\bBIP (?=\d)/g, 'BIP\u00a0');

test('PASSING: the offline and server checks classify as the kit does, and every language has its page', async () => {
  const facts = emptyFacts('regtest');
  const offline = offlineRows(itemsOf([P2TR, P2WPKH]), (a) => classify_address(facts, a, 'regtest'));
  assert.deepEqual(offline.map((r) => [r.type, r.level, r.group]), [
    ['type_p2tr', 'EXPOSED_AT_REST', 'visible'],
    ['type_p2wpkh', 'UNDETERMINED', 'chain'],
  ]);

  const items = itemsOf([P2PKH, P2WPKH]);
  const told = [];
  const read1 = await esploraFacts({ fetchFn: world().fetchFn, base: BASE, network: 'regtest', entries: JSON.parse(parse_addresses(`${P2PKH}\n${P2WPKH}`, 'regtest')), onAddress: (i, n) => told.push(`${i}/${n}`) });
  assert.deepEqual(told, ['1/2', '2/2']);
  assert.equal(read1.history, 'partial');
  const json = JSON.stringify(read1);
  const report = JSON.parse(scan_address_list(json, `${P2PKH}\n${P2WPKH}`, 'regtest'));
  const rows = chainRows(items, (a) => classify_address(json, a, 'regtest'), report, [], null, new Map([[P2PKH, 2], [P2WPKH, 0]]));
  assert.deepEqual(rows.map((r) => r.group), ['visible', 'visible']);
  assert.deepEqual(rows.map((r) => r.used), [true, false]);
  assert.deepEqual(counts(rows), { visible: 2, chain: 0, unknown: 0, spend: 0 });

  for (const lang of LANGUAGES) {
    const html = page(lang);
    const dict = load(lang);
    assert.ok(html.startsWith(`<!doctype html>\n<html lang="${lang}" dir="${RTL.has(lang) ? 'rtl' : 'ltr'}">`), lang);
    assert.ok(html.includes(`<link rel="canonical" href="${urlOf(lang)}">`), lang);
    assert.equal([...html.matchAll(/<link rel="alternate" hreflang=/g)].length, LANGUAGES.length + 1, lang);
    const ld = JSON.parse(html.match(/<script type="application\/ld\+json">(.*?)<\/script>/s)[1]);
    assert.equal(ld[1].mainEntity.length, 7, lang);
    assert.equal(ld[0].inLanguage, lang);
    assert.equal(pageData(lang).lang, lang);
    assert.ok(!/\{\{/.test(html), lang);
    assert.ok(html.includes(`<title>${escaped(dict.meta.title)}</title>`), `${lang}: its own title`);
    assert.ok(html.includes(shown(dict.hero.title_1)), `${lang}: its own heading`);
    // The migration itself, in its own words: a new SegWit address, never a Taproot one.
    assert.ok(html.includes('id="move"') && html.includes(shown(dict.move.s1_text)) && dict.move.s1_text.includes('bc1q') && dict.move.s1_text.includes('bc1p'), `${lang}: the migration section`);
  }
});

test('PASSING: every page links to the public repository from a corner ribbon and from its footer, named in its own language', () => {
  assert.equal(REPO, 'https://github.com/btcmigrationkit/btc-migration-kit');
  assert.ok(LUCIDE.github, 'the GitHub mark is drawn by the page, from no CDN');
  for (const lang of LANGUAGES) {
    const html = page(lang);
    const label = load(lang).header.github;
    assert.ok(label && label.includes('GitHub'), `${lang}: the label names GitHub`);
    assert.ok(html.includes(`<a class="gh-ribbon" href="${REPO}" aria-label="${escaped(label)}">`), `${lang}: the ribbon`);
    assert.ok(html.includes(`<a class="foot-repo" href="${REPO}">`) && html.includes(`${escaped(label)}</a>`), `${lang}: the footer link`);
    // NEUTRAL: the links only lead there; the page loads nothing from GitHub.
    assert.ok(!/(src|href)="https:\/\/[^"]*github[^"]*\.(js|css|png|svg|woff2?)"/.test(html), `${lang}: nothing loaded from GitHub`);
  }
});

test('BREAKING: failing servers give no facts, a key is refused unrepeated, a missing text is refused', async () => {
  const entries = JSON.parse(parse_addresses(`${P2PKH}\n${P2WPKH}`, 'regtest'));
  let calls = 0;
  let heights = 0;
  const cases = [
    [{ 'blocks/tip/hash': new Error('down') }, 'no answer'],
    [{ [`address/${P2PKH}`]: undefined }, 'HTTP 404'],
    [{ [`address/${P2PKH}`]: 'x'.repeat(2 * 1024 * 1024 + 1) }, 'too long'],
    [{ [`address/${P2PKH}/utxo`]: JSON.stringify([{ txid: 'nope', vout: 0, value: 1, status: { confirmed: true, block_height: 1 } }]) }, 'another shape'],
    [{ [`tx/${SPEND.txid}/hex`]: 'zz' }, 'not hex'],
    // Since 0.1.3 a block on top no longer fails the reading (web/fix3-suite-tip.test.mjs): a chain
    // that changed at or below the first tip does, the block at its height changed too.
    [{ 'blocks/tip/hash': () => (calls++ === 0 ? TIP.hash : 'ff'.repeat(32)), [`block-height/${TIP.height}`]: () => (heights++ === 0 ? TIP.hash : 'ee'.repeat(32)) }, 'changed at or below'],
  ];
  for (const [over, says] of cases) {
    calls = 0;
    heights = 0;
    await assert.rejects(read(world(over).fetchFn, entries), (e) => e instanceof FactsUnreadable && e.message.includes(says), says);
  }
  const wif = 'cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA';
  assert.throws(() => parse_addresses(wif, 'regtest'), (e) => !String(e.message ?? e).includes(wif));
  assert.throws(() => renderPage('en', '<p>{{t:hero.nope}}</p>', '00', '0.8.1'), /no text hero.nope/);
  assert.throws(() => renderPage('en', '<p>{{nope}}</p>', '00', '0.8.1'), /no value nope/);
});

test('BREAKING: an address the server does not give is left out and shown from the address alone; without that consent, with every address failing, or the tip or a transaction failing, nothing is concluded', async () => {
  const entries = JSON.parse(parse_addresses(`${P2PKH}\n${P2WPKH}`, 'regtest'));
  const refusing = world({ [`address/${P2PKH}/utxo`]: { status: 400 } });
  const refused = [];
  const facts = await esploraFacts({ fetchFn: refusing.fetchFn, base: BASE, network: 'regtest', entries, readAt: '2026-12-11T00:00:00Z', refused });
  assert.deepEqual(refused, [P2PKH]);
  // Nothing of the refused address joins the facts: neither its counts nor the spend its history would have named.
  assert.deepEqual(facts.scripts.map((x) => x.script_pubkey), [entries[1].script_pubkey]);
  assert.deepEqual([facts.utxos.length, facts.transactions.length], [0, 0]);
  assert.ok(!refusing.asked.some((u) => u.includes(SPEND.txid)));
  assert.match(facts.source, /gave nothing for 1 address\(es\), which these facts leave out/);
  const json = JSON.stringify(facts);
  const report = JSON.parse(scan_address_list(json, P2WPKH, 'regtest'));
  const rows = chainRows(itemsOf([P2PKH, P2WPKH]), (a) => classify_address(json, a, 'regtest'), report, refused, (a) => classify_address(emptyFacts('regtest'), a, 'regtest'));
  assert.deepEqual(rows.map((r) => [r.group, r.refused === true, r.outputs]), [['chain', true, null], ['unknown', false, 0]]);
  // An address's own request failing in any way leaves it out too: a browser sees a refusal sent
  // without the CORS header as no answer at all. So do statistics that do not add up (servers that
  // count transactions but no outputs would make every spend count 0).
  for (const over of [
    { [`address/${P2PKH}/utxo`]: new Error('no CORS header') },
    { [`address/${P2PKH}`]: { status: 429 } },
    { [`address/${P2PKH}`]: { status: 503 } },
    { [`address/${P2PKH}`]: JSON.stringify({ chain_stats: { tx_count: 2, funded_txo_count: 0, spent_txo_count: 0 } }) },
    { [`address/${P2PKH}`]: JSON.stringify({ chain_stats: { tx_count: 2, funded_txo_count: 1, spent_txo_count: 2 } }) },
  ]) {
    const out = [];
    const f = await esploraFacts({ fetchFn: world(over).fetchFn, base: BASE, network: 'regtest', entries, refused: out });
    assert.deepEqual([out, f.scripts.length], [[P2PKH], 1], JSON.stringify(over).slice(0, 80));
  }
  // The same refusal fails the reading when the caller did not ask to leave addresses out; every
  // address failing, the tip refused, or a transaction unreadable fails it in any case.
  await assert.rejects(read(refusing.fetchFn, entries), (e) => e instanceof FactsUnreadable && e.message.includes('HTTP 400'));
  for (const [over, says] of [
    [{ [`address/${P2PKH}`]: { status: 400 }, [`address/${P2WPKH}`]: { status: 400 } }, 'no address could be read'],
    [{ 'blocks/tip/hash': { status: 400 } }, 'HTTP 400'],
    [{ [`tx/${SPEND.txid}/hex`]: { status: 404 } }, 'HTTP 404'],
  ]) {
    await assert.rejects(esploraFacts({ fetchFn: world(over).fetchFn, base: BASE, network: 'regtest', entries, refused: [] }), (e) => e instanceof FactsUnreadable && e.message.includes(says), says);
  }
  // A mempool instance on an Electrum backend has no txs/chain route: the history comes from txs.
  const page = [{ txid: SPEND.txid, status: { confirmed: true, block_height: SPEND.height }, vin: [{ prevout: { scriptpubkey: SPEND.prevout_scripts[0] } }] }];
  const electrum = world({ [`address/${P2PKH}/txs/chain`]: undefined, [`address/${P2PKH}/txs`]: JSON.stringify(page) });
  const viaTxs = await esploraFacts({ fetchFn: electrum.fetchFn, base: BASE, network: 'regtest', entries, refused: [] });
  assert.deepEqual(viaTxs.transactions.map((t) => t.txid), [SPEND.txid]);
  assert.ok(electrum.asked.some((u) => u.endsWith(`address/${P2PKH}/txs`)));
});

test('DERIVED: the servers offered are those the server check passes, and its judgement drops each fault met on 2026-12-11', async () => {
  // Every server offered was tried and none is excluded on purpose.
  for (const [network, list] of Object.entries(SERVERS)) {
    for (const s of list) assert.ok(CANDIDATES[network].includes(s.base) && !(s.base in EXCLUDED), s.base);
  }
  assert.equal(SERVERS.bitcoin[0].base, 'https://mempool.space/api');
  // As a browser: an answer without the page's CORS permission is no answer.
  const answer = (acao) => async () => ({ ok: true, status: 200, headers: new Headers(acao ? { 'access-control-allow-origin': acao } : {}), text: async () => '' });
  assert.ok(await asBrowser(answer('*'))('u'));
  assert.ok(await asBrowser(answer(ORIGIN))('u'));
  await assert.rejects(asBrowser(answer(null))('u'), TypeError);
  await assert.rejects(asBrowser(answer('https://example.org'))('u'), TypeError);
  // The judgement, on the cases the real servers showed.
  const counts = { a: [30, 15], b: [182, 91] };
  const p = (base, height, c = counts, refused = []) => ({ base, read: true, height, counts: c, refused });
  const verdicts = judge([
    p('mempool', 100), p('esplora', 100), p('mirror', 100, counts, ['genesis']),
    p('one-behind', 99),
    p('other-chain', 3_183_587, {}, ['a', 'b']),
    p('ahead-of-all', 106),
    p('counts-zero', 100, { a: [30, 0], b: [182, 0] }),
    p('refuses-a', 100, { b: [182, 91] }, ['a']),
    { base: 'no-cors', read: false, reason: 'tip: no answer' },
  ], ['genesis']);
  assert.deepEqual(verdicts.map((v) => [v.base, v.pass]), [
    ['mempool', true], ['esplora', true], ['mirror', true], ['one-behind', true],
    ['other-chain', false], ['ahead-of-all', false], ['counts-zero', false], ['refuses-a', false], ['no-cors', false],
  ]);
  assert.match(verdicts[4].reason, /most servers give 100/);
});

test('NEUTRAL: two builds are identical, one CSP everywhere, the offline rows fetch nothing', () => {
  const again = join(mkdtempSync(join(tmpdir(), 'bmk-web-test-')), 'dist');
  build(again);
  const second = tree(again);
  assert.deepEqual([...FILES.keys()].sort(), [...second.keys()].sort());
  for (const [k, v] of FILES) assert.ok(v.equals(second.get(k)), k);
  rmSync(join(again, '..'), { recursive: true, force: true });
  for (const lang of LANGUAGES) assert.ok(page(lang).includes(`content="${csp()}"`), lang);
  const origins = ['https://blockstream.info', 'https://btcscan.org', 'https://mempool.bitaroo.net', 'https://mempool.ninja', 'https://mempool.space'];
  assert.ok(csp().includes(`connect-src 'self' ${origins.join(' ')};`));
  assert.deepEqual(serverOrigins(), origins);
  const facts = emptyFacts('regtest');
  assert.equal(offlineRows(itemsOf([P2WPKH]), (x) => classify_address(facts, x, 'regtest')).length, 1);
});

test('INVERSE: offline and server words differ only where the chain decides; plurals, direction and links per language', async () => {
  const entries = JSON.parse(parse_addresses(P2WPKH, 'regtest'));
  const { fetchFn, asked } = world();
  const facts = JSON.stringify(await read(fetchFn, entries));
  assert.ok(asked.every((u) => !u.includes(P2PKH)), 'only the address checked is asked about');
  const report = JSON.parse(scan_address_list(facts, P2WPKH, 'regtest'));
  const [row] = chainRows(itemsOf([P2WPKH]), (a) => classify_address(facts, a, 'regtest'), report);
  assert.deepEqual([row.level, row.group, row.outputs], ['UNDETERMINED', 'unknown', 0]);
  assert.equal(groupOf('UNDETERMINED', true), 'chain');
  for (const level of ['EXPOSED_AT_REST', 'EXPOSED_ON_SPEND']) assert.equal(groupOf(level, true), groupOf(level, false));

  const en = load('en').dyn;
  assert.equal(plural(en, 'en', 'addresses', 1), '1 address');
  assert.equal(plural(en, 'en', 'addresses', 3), '3 addresses');
  const ar = load('ar').dyn;
  assert.deepEqual([1, 2, 3, 11].map((n) => plural(ar, 'ar', 'addresses', n)), ['عنوان واحد', 'عنوانان', '3 عناوين', '11 عنوانًا']);
  for (const lang of LANGUAGES) {
    const dyn = load(lang).dyn;
    // Each count shows its number, unless its form names that number alone and writes it as a word.
    const rules = new Intl.PluralRules(lang);
    for (const n of [0, 1, 2, 3, 5, 11, 21, 100]) {
      const text = plural(dyn, lang, 'addresses', n);
      assert.ok(text.includes(String(n)) || (single(lang, rules.select(n)) && text.length > 0), `${lang} ${n}`);
    }
    const html = page(lang);
    assert.equal(html.includes('dir="rtl"'), RTL.has(lang), lang);
    for (const other of LANGUAGES) assert.ok(html.includes(`hreflang="${other}" lang="${other}"`), `${lang} links ${other}`);
    assert.ok(html.includes(`lang="${lang}" aria-current="page"`), `${lang} marks itself`);
  }
});

test('DERIVED: the sitemap, the resources, the names and words, and the sixteen languages', () => {
  const sitemap = FILES.get('sitemap.xml').toString('utf8');
  // The home page, the list of articles, each article, the download page, the page for custodians and the page on BIP 362,
  // in every language (see the DERIVED tests of the learn pages and of the download page, and web/bip362.test.mjs).
  const pages = (5 + ARTICLES.length) * LANGUAGES.length;
  assert.equal([...sitemap.matchAll(/<loc>/g)].length, pages);
  assert.equal([...sitemap.matchAll(/<xhtml:link /g)].length, pages * (LANGUAGES.length + 1));
  assert.ok(FILES.get('robots.txt').toString('utf8').includes(`Sitemap: ${SITE}/sitemap.xml`));
  for (const lang of LANGUAGES) {
    // What a page loads (scripts, styles, images, fonts) comes from the site itself, and is there.
    for (const m of page(lang).matchAll(/<(?:script|img|link)[^>]*?(?:src|href)="([^"]+)"[^>]*>/g)) {
      if (/rel="(canonical|alternate)"/.test(m[0])) continue;
      assert.ok(!/^[a-z]+:\/\//i.test(m[1]), `${lang} loads ${m[1]}`);
      assert.ok(FILES.has(posix.join(pathOf(lang), m[1])), `${lang} loads ${m[1]}, which the site does not hold`);
    }
    // The picture of a shared link is the site's own, at the size the page declares; a shared link
    // names the fifteen other languages.
    assert.ok(page(lang).includes(`<meta property="og:image" content="${SITE}/og.png">`), lang);
    assert.equal([...page(lang).matchAll(/<meta property="og:locale:alternate" content="[a-z]{2}_[A-Z]{2}">/g)].length, LANGUAGES.length - 1, lang);
  }
  const size = (png) => [png.subarray(1, 4).toString('latin1'), png.readUInt32BE(16), png.readUInt32BE(20)];
  assert.deepEqual(size(FILES.get('og.png')), ['PNG', 1200, 630]);
  assert.deepEqual(size(FILES.get('touch-icon.png')), ['PNG', 180, 180]);
  for (const [name, bytes] of FILES) {
    if (!/\.(html|js|css|xml|txt|json|svg)$/.test(name) || name.startsWith('pkg/') || name.includes('LICENSE')) continue;
    const text = bytes.toString('utf8');
    // The authors' project is named only in the two spellings of web/authors.mjs (the footer's line,
    // the page for custodians); web/custody.test.mjs holds where.
    assert.ok(!NAMES.test(withoutAllowed(text)), `${name} names a product of the kit's authors`);
    assert.ok(!TYPOGRAPHY.test(text), `${name} holds an em dash or an emoji`);
  }
  // The page holds the icons it shows, and only those.
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  const scripts = ['app.js', 'model.js', 'build.mjs', 'census.mjs', 'custody.mjs', 'bip362.js'].map((f) => readFileSync(join(WEB_DIR, f), 'utf8')).join('\n');
  const named = [...template.matchAll(/\{\{icon:([a-z0-9-]+):/g), ...scripts.matchAll(/icon\('([a-z0-9-]+)'/g)].map((m) => m[1]);
  for (const name of named) assert.ok(name in LUCIDE, `the page shows ${name}, which icons.js does not hold`);
  for (const name of Object.keys(LUCIDE)) assert.ok(named.includes(name) || scripts.includes(`'${name}'`), `icons.js holds ${name}, which no page shows`);
  for (const lang of LANGUAGES) assert.deepEqual(check(lang), [], lang);
});

// ---- Lot W3: the learn pages, the 404 page, the structured data and the addresses of other networks.

const learnPage = (lang, slug) => FILES.get(`${learnPath(lang, slug)}index.html`).toString('utf8');
const attr = (html, re) => [...html.matchAll(re)].map((m) => m[1]);
const titleOf = (html) => html.match(/<title>(.*?)<\/title>/s)[1];
const unescaped = (s) => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const ldOf = (html) => [...html.matchAll(/<script type="application\/ld\+json">(.*?)<\/script>/gs)].flatMap((m) => [JSON.parse(m[1])].flat());
const hex = (bytes) => Buffer.from(bytes).toString('hex');
/** The file a link of the page `from` (a path of the site) leads to: folders end with index.html. */
function target(from, href) {
  const [path] = href.split('#');
  let p = href.startsWith('/') ? path.slice(1) : posix.join(posix.dirname(from), path);
  if (p === '.' || p === './') p = '';
  if (p.startsWith('./')) p = p.slice(2);
  if (p === '' || p.endsWith('/')) p += 'index.html';
  return p;
}

// The test's own encoders (independent of web/other-chains.js), held to BIP 173's address below.
const BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function bechPolymod(values) {
  const gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    gen.forEach((g, i) => { if ((top >>> i) & 1) chk ^= g; });
  }
  return chk >>> 0;
}
function bech32Encode(hrp, words, spec = 'bech32') {
  const expanded = [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31)];
  const mod = bechPolymod([...expanded, ...words, 0, 0, 0, 0, 0, 0]) ^ (spec === 'bech32' ? 1 : 0x2bc830a3);
  const check = [0, 1, 2, 3, 4, 5].map((i) => (mod >>> (5 * (5 - i))) & 31);
  return `${hrp}1${[...words, ...check].map((w) => BECH32[w]).join('')}`;
}
function toWords(bytes) {
  const out = [];
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = ((acc << 8) | b) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out.push((acc >> bits) & 31);
    }
  }
  if (bits > 0) out.push((acc << (5 - bits)) & 31);
  return out;
}
function base58(bytes) {
  let n = BigInt(`0x${hex(bytes) || '0'}`);
  let s = '';
  while (n > 0n) {
    s = B58[Number(n % 58n)] + s;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    s = `1${s}`;
  }
  return s;
}
const sha256d = (b) => createHash('sha256').update(createHash('sha256').update(b).digest()).digest();
const base58check = (payload) => base58(Buffer.concat([Buffer.from(payload), sha256d(Buffer.from(payload)).subarray(0, 4)]));
const bytes = (n, from = 1) => Buffer.from(Array.from({ length: n }, (_, i) => (from + i * 7) & 0xff));

/** Addresses of other networks: real ones where a published one is known, built otherwise. */
const EIP55 = ['0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', '0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359', '0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB', '0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb'];
const COSMOS_HUB = 'cosmos1hsk6jryyqjfhp5dhc55tc9jtckygx0eph6dd02';
const MONERO = '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A';
const OTHER = [
  ['evm', EIP55[0]],
  ['evm', EIP55[0].toLowerCase()],
  ['tron', 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'],
  ['litecoin', 'LaMT348PWRnrqeeWArpwQPbuanpXDZGEUz'],
  ['litecoin', bech32Encode('ltc', [0, ...toWords(bytes(20))])],
  ['dogecoin', 'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7L'],
  ['xrp', 'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh'],
  ['stellar', 'GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ'],
  ['cosmos', COSMOS_HUB],
  ['cosmos', bech32Encode('osmo', bech32Decode(COSMOS_HUB).words)],
  ['monero', MONERO],
  ['zcash', base58check([0x1c, 0xb8, ...bytes(20)])],
  ['zcash', base58check([0x1c, 0xbd, ...bytes(20, 9)])],
  ['zcash', bech32Encode('zs', toWords(bytes(43)))],
  ['zcash', bech32Encode('u', toWords(bytes(64)), 'bech32m')],
  ['solana', 'So11111111111111111111111111111111111111112'],
];
/** Bitcoin addresses: the examples the site shows, the genesis block's, a testnet one. */
const BITCOIN = ['1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA', '37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf', 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
  'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', 'tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl'];

test('PASSING: every article of the learn pages is complete in the sixteen languages and built in its language, with the list of articles', () => {
  assert.deepEqual(checkRegistry(), []);
  for (const lang of LANGUAGES) {
    assert.deepEqual(checkLearn(lang), [], lang);
    const learn = loadLearn(lang);
    const dict = load(lang);
    const head = `<!doctype html>\n<html lang="${lang}" dir="${RTL.has(lang) ? 'rtl' : 'ltr'}">`;
    const hubFile = `${learnPath(lang)}index.html`;
    const hub = learnPage(lang);
    assert.ok(hub.startsWith(head), `${lang} list`);
    assert.equal(unescaped(titleOf(hub)), `${dict.learn.hub_title}${SEPARATOR}${BRAND}`);
    // The list holds every article, in the registry's order, each card with its title and description.
    assert.deepEqual(attr(hub, /<a class="learn-card" href="([^"]+)"/g).map((h) => target(hubFile, h)), ARTICLES.map((x) => `${learnPath(lang, x.slug)}index.html`), lang);
    const list = ldOf(hub).find((x) => x['@type'] === 'CollectionPage');
    assert.deepEqual(list.mainEntity.itemListElement.map((x) => x.url), ARTICLES.map((x) => learnUrl(lang, x.slug)));
    for (const a of ARTICLES) {
      const html = learnPage(lang, a.slug);
      const art = learn[a.slug];
      const where = `${lang} ${a.slug}`;
      assert.ok(html.startsWith(head), where);
      assert.equal(unescaped(titleOf(html)), `${plainOf(art.title)}${SEPARATOR}${BRAND}`, where);
      assert.ok(html.includes(`<h1>${shown(plainOf(art.title))}</h1>`), where);
      assert.ok(html.includes(`<meta name="description" content="${escaped(plainOf(art.description))}">`), where);
      // Every block of the text is on the page: its headings, its lists and its commands.
      const body = html.match(/<article class="prose">([\s\S]*?)<\/article>/)[1];
      assert.equal((body.match(/<h2>/g) ?? []).length, art.body.filter((b) => b.startsWith('## ')).length, where);
      // Every command as written, one per line, consecutive commands in one block.
      const pres = [...body.matchAll(/<pre><code>([\s\S]*?)<\/code><\/pre>/g)].map((m) => m[1]);
      assert.deepEqual(pres.flatMap((p) => attr(p, /<span class="cmd">(.*?)<\/span>/g)), art.body.filter((b) => b.startsWith('$ ')).map((c) => escaped(c.slice(2))), where);
      assert.ok(pres.every((p) => p.replace(/<span class="cmd">.*?<\/span>/g, '') === ''), where);
      assert.equal(pres.length, art.body.filter((b, i) => b.startsWith('$ ') && !(art.body[i - 1] ?? '').startsWith('$ ')).length, where);
      const ld = ldOf(html);
      const tech = ld.find((x) => x['@type'] === 'TechArticle');
      assert.deepEqual([tech.inLanguage, tech.headline, tech.url, tech.datePublished, tech.dateModified], [lang, plainOf(art.title), learnUrl(lang, a.slug), a.published, a.modified], where);
      assert.deepEqual(ld.find((x) => x['@type'] === 'BreadcrumbList').itemListElement.map((x) => x.item), [urlOf(lang), learnUrl(lang), learnUrl(lang, a.slug)], where);
      // Its related articles, and the way to the part of the address check it leads to.
      const related = html.match(/<section class="related"[\s\S]*?<\/section>/)[0];
      assert.deepEqual(attr(related, /href="([^"]+)"/g).map((h) => target(`${learnPath(lang, a.slug)}index.html`, h)), a.related.map((r) => `${learnPath(lang, r)}index.html`), where);
      const cta = html.match(/<aside class="to-check">[\s\S]*?<a class="btn btn-primary" href="([^"]+)"/)[1];
      assert.equal(cta.split('#')[1], a.tool, where);
    }
  }
});

test('PASSING: the home page lists six articles in its language and names the kit as an organisation and a website; the 404 page answers in the sixteen languages', () => {
  for (const lang of LANGUAGES) {
    const html = page(lang);
    const learn = loadLearn(lang);
    const dict = load(lang);
    const section = html.match(/<section class="sec" id="learn"[\s\S]*?<\/section>/)[0];
    assert.deepEqual(attr(section, /<a class="learn-card" href="([^"]+)"/g).map((h) => target(`${pathOf(lang)}index.html`, h)), HOME_ARTICLES.map((s) => `${learnPath(lang, s)}index.html`), lang);
    for (const s of HOME_ARTICLES) assert.ok(section.includes(`<b>${shown(plainOf(learn[s].title))}</b>`), `${lang} ${s}`);
    assert.ok(section.includes(`<h2 id="learn-title">${shown(dict.learn.home_title)}</h2>`), lang);
    assert.equal(target(`${pathOf(lang)}index.html`, html.match(/<a class="foot-learn" href="([^"]+)">/)[1]), `${learnPath(lang)}index.html`, lang);
    const ld = ldOf(html);
    const org = ld.find((x) => x['@type'] === 'Organization');
    assert.deepEqual([org.name, org.url, org.logo, org.sameAs.includes(REPO)], [BRAND, `${SITE}/`, `${SITE}/touch-icon.png`, true], lang);
    const site = ld.find((x) => x['@type'] === 'WebSite');
    assert.deepEqual([site.name, site.url, site.publisher['@id'], site.inLanguage], [BRAND, `${SITE}/`, ORGANIZATION['@id'], LANGUAGES], lang);
    assert.ok(FILES.has(org.logo.slice(SITE.length + 1)), 'the logo is a file of the site');
  }
  const notFound = FILES.get('404.html').toString('utf8');
  assert.ok(notFound.includes('<meta name="robots" content="noindex">') && !notFound.includes('rel="canonical"'));
  for (const lang of LANGUAGES) {
    const d = load(lang).learn;
    assert.ok(notFound.includes(`<li lang="${lang}" dir="${RTL.has(lang) ? 'rtl' : 'ltr'}"><b>${shown(d.notfound_title)}</b><span>${shown(d.notfound_text)}</span>`), lang);
    assert.ok(notFound.includes(`<a href="/${pathOf(lang)}#check">${shown(d.notfound_tool)}</a><a href="/${learnPath(lang)}">${shown(d.nav)}</a>`), lang);
  }
  // It is served at any depth: what it loads and where it leads start at the root of the site.
  for (const ref of attr(notFound, /(?:src|href)="([^"]+)"/g)) assert.ok(/^(\/|#|https:\/\/)/.test(ref), ref);
});

test('PASSING: an address of another network is named, in every language; a Bitcoin address is read as before', () => {
  for (const [chain, text] of OTHER) {
    assert.equal(otherChainOf(text)?.chain, chain, text);
    const r = readAddress(text, parse_addresses);
    assert.equal(r.refusal, `other_chain:${otherChainOf(text).name}`, text);
  }
  assert.equal(otherChainOf(bech32Encode('osmo', bech32Decode(COSMOS_HUB).words)).name, 'Osmosis');
  for (const chain of Object.keys(CHAIN_NAMES)) assert.ok(OTHER.some(([c]) => c === chain), `a case of ${chain}`);
  const evm = readAddress(EIP55[0], parse_addresses).refusal;
  for (const lang of LANGUAGES) {
    const d = load(lang).dyn;
    assert.equal(refusalText(d, evm), fill(d.other_chain, { chain: isolate('Ethereum/EVM') }), lang);
    assert.ok(refusalText(d, evm).includes('Ethereum/EVM') && refusalShort(d, evm).includes('Ethereum/EVM'), lang);
    assert.ok(!/\{chain\}/.test(refusalText(d, evm) + refusalShort(d, evm)), lang);
  }
  assert.deepEqual(readAddress(BITCOIN[2], parse_addresses), { address: BITCOIN[2], type: 'type_p2wpkh', network: 'bitcoin' });
});

test('BREAKING: an altered copy of an article, a missing one or a faulty registry is refused, each fault named', () => {
  const en = loadLearn('en');
  const alter = (fn) => {
    const copy = structuredClone(loadLearn('fr'));
    fn(copy);
    return checkLearn('fr', copy, en);
  };
  const has = (faults, re) => assert.ok(faults.some((f) => re.test(f)), `${re}: ${faults.join(' | ')}`);
  assert.deepEqual(alter(() => {}), []);
  has(alter((c) => delete c['address-reuse']), /the article address-reuse is missing/);
  has(alter((c) => { c['address-reuse'].extra = 'x'; }), /address-reuse\.extra is not a member/);
  has(alter((c) => c['address-reuse'].body.shift()), /address-reuse has \d+ blocks, the master \d+/);
  has(alter((c) => c['address-reuse'].body.pop()), /address-reuse block \d+ differs from the master \(ol\[3\]/);
  has(alter((c) => { c['bip-362-explained'].body[1] = c['bip-362-explained'].body[1].replace('pull/2294', 'pull/2295'); }), /bip-362-explained block 1 differs from the master/);
  has(alter((c) => { const b = c['check-with-your-own-node'].body; b[b.indexOf('$ cargo build --release')] = '$ cargo build'; }), /check-with-your-own-node block \d+ differs from the master \(pre: cargo build instead/);
  has(alter((c) => { c['exposure-levels'].body[1] += ' `EXPOSED_ELSEWHERE`'; }), /exposure-levels block 1 differs from the master/);
  has(alter((c) => { c['what-is-btc-migration-kit'].lead += ' [ici](learn:nope)'; }), /lead links to learn:nope, which no page holds/);
  // The forbidden word is built from its parts, so that this file does not carry it.
  has(alter((c) => { c['quantum-risk-bitcoin'].lead += ` Bitcoin deviendrait ${['post', 'quantique'].join('-')}.`; }), /quantum-risk-bitcoin\.lead holds \/post-\?quantique/);
  has(alter((c) => { c['address-reuse'].lead += ' Vos bitcoins sont protégés.'; }), /address-reuse\.lead holds \/\(\?<!/);
  has(alter((c) => { c['address-reuse'].lead += ' En 2031, tout change.'; }), /names the year 2031/);
  has(alter((c) => { c['address-reuse'].lead += ' Une suite \u2014 sans fin.'; }), /address-reuse\.lead holds \/\\u2014\/u/);
  has(alter((c) => { c['address-reuse'].lead += ' Attention : ceci.'; }), /address-reuse\.lead has a breakable space beside a sign/);
  has(alter((c) => { c['address-reuse'].title = 'Réutilisation '.repeat(5); }), /address-reuse: the title is \d+ wide/);
  has(alter((c) => { c['address-reuse'].description = 'Trop court.'; }), /address-reuse: the description is \d+ wide/);
  has(alter((c) => { c['address-reuse'].title = c['public-key-vs-address'].title; }), /has the title of/);
  has(alter((c) => { c['bip-360-p2mr'].lead = c['bip-360-p2mr'].lead.replace('BIP 360', 'BIP360'); }), /bip-360-p2mr\.lead drops "BIP 360"/);
  has(alter((c) => { c['address-reuse'].body[1] = ''; }), /address-reuse\.body\[1\] is empty/);
  const reg = (fn) => {
    const copy = structuredClone(ARTICLES);
    fn(copy);
    return checkRegistry(copy);
  };
  has(reg((c) => c[0].related.push('nope')), /lists nope, which is not an article/);
  has(reg((c) => c.push({ ...c[0] })), /is listed twice/);
  has(reg((c) => { c[1].modified = '2026-01-01'; }), /has dates 2026-12-12 and 2026-01-01/);
  has(reg((c) => { c[2].tool = 'nowhere'; }), /leads to #nowhere, which the home page does not hold/);
  has(reg((c) => { c[3].related = [c[3].related[0]]; }), /lists 1 related articles/);
  has(checkRegistry(ARTICLES, ['nope']), /the home page lists nope/);
  // A page asked for an article its language does not hold is not built.
  assert.throws(() => renderArticle('fr', '{{main}}', { slug: 'nope', related: [], tool: 'check', published: '2026-12-12', modified: '2026-12-12' }), /no text for the article nope/);
  // The home page keeps quantum out: only the learn pages may name it.
  const dict = structuredClone(load('en'));
  dict.hero.sub += ' Quantum.';
  has(check('en', dict), /hero\.sub holds/);
  // Hebrew: a prefix joined to a Latin word by a hyphen a line can break after (Chrome left ל- alone at
  // the end of a title's line) is refused, in an article and on the home page; the hyphen that cannot
  // break passes, and so does a hyphen between two Hebrew words.
  const heLearn = structuredClone(loadLearn('he'));
  heLearn['address-reuse'].lead += ' ראו ל-Taproot.';
  has(checkLearn('he', heLearn, en), /he: address-reuse\.lead joins a prefix with a hyphen a line can break after/);
  const hePage = structuredClone(load('he'));
  hePage.hero.sub += ' ל-Taproot.';
  has(check('he', hePage), /he: hero\.sub joins a prefix with a hyphen a line can break after/);
  for (const ok of [' ראו ל\u2011Taproot.', ' ארנקי רב-חתימות.']) {
    const copy = structuredClone(loadLearn('he'));
    copy['address-reuse'].lead += ok;
    assert.deepEqual(checkLearn('he', copy, en), [], ok);
  }
  // No page presses the reader to hurry, in any language: an article or a text of the home page that
  // does is refused, and the fault names the list of urgent words it matched.
  for (const [lang, phrase, list] of [
    ['en', ' Moving them is urgent.', 0], ['fr', ' Il sera trop tard.', 0], ['de', ' Es ist dringend.', 0], ['tr', ' Bu acil.', 0],
    ['ru', ' Это срочно.', 1], ['ja', ' 手遅れになる前に。', 1], ['zh', ' 情况紧急。', 1], ['ar', ' الأمر عاجل.', 1], ['he', ' זה דחוף.', 1], ['hi', ' यह अत्यावश्यक है।', 1],
  ]) {
    const copy = structuredClone(loadLearn(lang));
    copy['address-reuse'].lead += phrase;
    assert.ok(checkLearn(lang, copy, en).includes(`${lang}: address-reuse.lead holds ${URGENCY[list]}`), `${lang}: ${phrase}`);
    const page = structuredClone(load(lang));
    page.hero.sub += phrase;
    assert.ok(check(lang, page).includes(`${lang}: hero.sub holds ${URGENCY[list]}`), `${lang}: ${phrase} on the home page`);
  }
});

test('BREAKING: a near miss of another network\'s address is not named: a wrong checksum, a wrong length, a Bitcoin typo, a secret', () => {
  const near = [
    EIP55[0].slice(0, -1),
    `${EIP55[0].slice(0, -1)}D`,
    'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6u',
    'LaMT348PWRnrqeeWArpwQPbuanpXDZGEUy',
    `${bech32Encode('ltc', [0, ...toWords(bytes(20))]).slice(0, -1)}q`,
    'DH5yaieqoZN36fDVciNyRueRGvGLR3mr7M',
    'rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTi',
    'GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGA',
    `${COSMOS_HUB.slice(0, -1)}3`,
    bech32Encode('unknownchain', bech32Decode(COSMOS_HUB).words),
    bech32Encode('cosmos', toWords(bytes(25))),
    `${MONERO.slice(0, -1)}B`,
    MONERO.slice(0, -1),
    base58check([0x1c, 0xb9, ...bytes(20)]),
    base58(Buffer.alloc(31, 0xff)),
    base58(Buffer.alloc(33, 0xff)),
    'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyX',
    '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabB',
    'not-an-address',
    `${EIP55[0]} ${EIP55[1]}`,
  ];
  assert.equal(base58Decode(near[14]).length, 31);
  for (const text of near) {
    assert.equal(otherChainOf(text), null, text);
    assert.equal(readAddress(text, parse_addresses).refusal, 'not_address', text);
  }
  // A private key or a recovery phrase is refused as such, whatever network its shape recalls.
  for (const secret of ['KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d', 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about']) {
    assert.equal(readAddress(secret, parse_addresses).refusal, 'secret');
  }
});

test('NEUTRAL: the tool page is the same with or without the learn pages but for their section and their link; no learn page runs a script but the offer of the language, the 404 none at all; a Bitcoin address is never named as another network\'s', () => {
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  for (const lang of LANGUAGES) {
    const full = renderPage(lang, template, '00', '0.8.1');
    const bare = renderPage(lang, template, '00', '0.8.1', []);
    assert.ok(!bare.includes('learn/') && !bare.includes('id="learn"'), lang);
    // The header and the phone's menu each hold a link to them.
    const stripped = full.replace(/ {2}<section class="sec" id="learn"[\s\S]*?<\/section>\n/, '').replace(/ {4}<a class="foot-learn"[^\n]*\n/, '').replace(/<a class="nav-learn" [^>]*>[\s\S]*?<\/a>/g, '');
    assert.equal(stripped, bare, lang);
    // The address check itself: its wizard, its page data and its structured data come first, as in W1.
    const ld = ldOf(page(lang));
    // The presentation video's VideoObject (2026-12-15) comes last (web/video.test.mjs).
    assert.deepEqual(ld.map((x) => x['@type']), ['WebApplication', 'FAQPage', 'Organization', 'WebSite', 'VideoObject'], lang);
  }
  for (const [name, bytes] of FILES) {
    if (!name.endsWith('.html') || (!name.includes('learn/') && name !== '404.html')) continue;
    const html = bytes.toString('utf8');
    const offers = html.match(/<script type="module" src="(?:\.\.\/)*lang-offer\.js"><\/script>/g) ?? [];
    assert.equal(offers.length, name === '404.html' ? 0 : 1, `${name}: the offer of the language`);
    assert.ok(!/<script(?! type="application\/ld\+json")/.test(html.replace(offers[0] ?? '', '')), `${name} runs a script`);
    assert.ok(html.includes(`content="${csp()}"`), `${name}: the same CSP`);
  }
  for (const text of BITCOIN) {
    assert.equal(otherChainOf(text), null, text);
    assert.ok(readAddress(text, parse_addresses).address, text);
  }
  for (const text of [P2PKH, P2WPKH, P2TR]) assert.equal(otherChainOf(text), null, text);
});

test('INVERSE: each learn page names the same page in every language, as its alternates and in its language menu', () => {
  for (const slug of [undefined, ...ARTICLES.map((x) => x.slug)]) {
    for (const lang of LANGUAGES) {
      const file = `${learnPath(lang, slug)}index.html`;
      const html = FILES.get(file).toString('utf8');
      const alternates = [...html.matchAll(/<link rel="alternate" hreflang="([^"]+)" href="([^"]+)">/g)].map((m) => [m[1], m[2]]);
      assert.deepEqual(alternates, [...LANGUAGES.map((l) => [l, learnUrl(l, slug)]), ['x-default', learnUrl('en', slug)]], file);
      assert.ok(html.includes(`<link rel="canonical" href="${learnUrl(lang, slug)}">`), file);
      const menu = [...html.matchAll(/<li><a href="([^"]+)" hreflang="([a-z]{2})" lang="[a-z]{2}"/g)].map((m) => [m[2], target(file, m[1])]);
      assert.deepEqual(menu, LANGUAGES.map((l) => [l, `${learnPath(l, slug)}index.html`]), file);
      assert.ok(html.includes(`lang="${lang}" aria-current="page"`), file);
    }
  }
});

test('INVERSE: every link of the site leads to a file it holds and to an anchor of that page; every article is reached from its list and from another article; links out of the learn pages lead to GitHub, and from the header to the documentation, only', () => {
  const inbound = new Map(ARTICLES.map((x) => [x.slug, new Set()]));
  for (const [name, bytes] of FILES) {
    if (!name.endsWith('.html')) continue;
    const html = bytes.toString('utf8');
    for (const raw of attr(html, /<a [^>]*?href="([^"]+)"/g)) {
      const href = unescaped(raw);
      if (/^https:\/\//.test(href)) {
        if (name.includes('learn/')) assert.ok(href.startsWith('https://github.com/') || href === DOCS || href === AUTHORS.url, `${name} links to ${href}`);
        continue;
      }
      if (href.startsWith('#')) {
        assert.ok(html.includes(`id="${href.slice(1)}"`), `${name}: no anchor ${href}`);
        continue;
      }
      // The page for custodians writes to the team: a mail, not a page (web/custody.test.mjs).
      if (href.startsWith('mailto:')) {
        assert.ok(name.includes('custodians/') && href.startsWith('mailto:contact@'), `${name} links to ${href}`);
        continue;
      }
      const file = target(name, href);
      assert.ok(FILES.has(file), `${name} links to ${href}, which the site does not hold`);
      const anchor = href.split('#')[1];
      if (anchor) assert.ok(FILES.get(file).toString('utf8').includes(`id="${anchor}"`), `${name} links to ${href}: no such anchor`);
      const m = /(?:^|\/)learn\/([a-z0-9-]+)\/index\.html$/.exec(file);
      if (m && file !== name) inbound.get(m[1]).add(name);
    }
    // The documentation, another site, is linked from the header (its row and the phone's menu) alone
    // on the learn pages.
    if (name.includes('learn/')) {
      const header = html.match(/<header class="top">[\s\S]*?<\/header>/)[0];
      assert.equal(attr(html, /<a [^>]*?href="([^"]+)"/g).filter((h) => h === DOCS).length, attr(header, /<a [^>]*?href="([^"]+)"/g).filter((h) => h === DOCS).length, `${name}: the documentation linked outside the header`);
    }
  }
  for (const [slug, from] of inbound) {
    for (const lang of LANGUAGES) {
      const list = `${learnPath(lang)}index.html`;
      assert.ok(from.has(list), `${lang}: the list leads to ${slug}`);
      assert.ok([...from].some((f) => f.startsWith(learnPath(lang)) && f !== list), `${lang}: ${slug} is reached from no other article`);
    }
  }
});

test('DERIVED: the sitemap names every page in every language with its alternates and the learn pages\' date; titles and descriptions stay within bounds in every script', () => {
  const xml = FILES.get('sitemap.xml').toString('utf8');
  const urls = [...xml.matchAll(/<url>([\s\S]*?)<\/url>/g)].map((m) => m[1]);
  const slugs = [null, '', ...ARTICLES.map((x) => x.slug), 'download', 'custodians', 'bip-362'];
  const urlIn = (s, l) => (s === null ? urlOf(l) : s === 'download' ? downloadUrl(l) : s === 'custodians' ? custodyUrl(l) : s === 'bip-362' ? bipUrl(l) : learnUrl(l, s || undefined));
  // The list of articles carries the date of the article changed last.
  const learnDate = (s) => (s === '' ? ARTICLES.map((x) => x.modified).sort().at(-1) : ARTICLES.find((x) => x.slug === s).modified);
  assert.equal(urls.length, slugs.length * LANGUAGES.length);
  for (const s of slugs) {
    for (const lang of LANGUAGES) {
      const u = urls.find((x) => x.includes(`<loc>${urlIn(s, lang)}</loc>`));
      assert.ok(u, `${lang} ${s}`);
      const alternates = [...u.matchAll(/hreflang="([^"]+)" href="([^"]+)"/g)].map((m) => [m[1], m[2]]);
      assert.deepEqual(alternates, [...LANGUAGES.map((l) => [l, urlIn(s, l)]), ['x-default', urlIn(s, 'en')]], `${lang} ${s}`);
      assert.equal(u.match(/<lastmod>(.*?)<\/lastmod>/)?.[1] ?? null, s === null ? null : s === 'download' ? RELEASE.date : s === 'custodians' ? CUSTODY_DATE : s === 'bip-362' ? BIP_DATE : learnDate(s), `${lang} ${s}`);
      assert.ok(FILES.has(`${urlIn(s, lang).slice(SITE.length + 1)}index.html`), `${lang} ${s}`);
    }
  }
  for (const [name, bytes] of FILES) {
    if (!name.endsWith('index.html')) continue;
    const html = bytes.toString('utf8');
    const lang = html.match(/<html lang="([a-z]{2})"/)[1];
    const title = unescaped(titleOf(html));
    const description = unescaped(html.match(/<meta name="description" content="([^"]*)">/)[1]);
    const max = lang === 'en' ? DESCRIPTION_MAX_EN : DESCRIPTION_MAX;
    assert.ok(widthOf(title) <= TITLE_MAX, `${name}: the title is ${widthOf(title)} wide`);
    assert.ok(widthOf(description) >= DESCRIPTION_MIN && widthOf(description) <= max, `${name}: the description is ${widthOf(description)} wide`);
    assert.ok(/(^|\/)(learn|download|custodians|bip-362)\//.test(name) ? title.endsWith(`${SEPARATOR}${BRAND}`) : title.startsWith(BRAND), `${name}: ${title}`);
  }
  assert.ok(load('en').meta.description.length < 155);
  // The articles the home page shows keep quantum out of it, as every text of the home page does.
  for (const lang of LANGUAGES) {
    for (const s of HOME_ARTICLES) {
      const a = loadLearn(lang)[s];
      assert.ok(!QUANTUM.test(plainOf(a.title)) && !QUANTUM.test(plainOf(a.description)), `${lang} ${s}`);
    }
  }
});

test('DERIVED: in the text every page shows, BIP keeps its number on its line; the head, the attributes and the scripts keep the texts as written', () => {
  let joined = 0;
  for (const [name, bytes] of FILES) {
    if (!name.endsWith('.html')) continue;
    const html = bytes.toString('utf8');
    const at = html.indexOf('<body');
    const parts = html.slice(at).split(/(<script[\s\S]*?<\/script>|<[^>]+>)/);
    parts.forEach((part, i) => {
      if (i % 2 === 0) assert.ok(!/\bBIP (?=\d)/.test(part), `${name}: a breakable space in ${part.slice(Math.max(0, part.indexOf('BIP ') - 20), part.indexOf('BIP ') + 12)}`);
      else assert.ok(!part.includes('BIP\u00a0'), `${name}: ${part.slice(0, 60)}`);
    });
    assert.ok(!html.slice(0, at).includes('BIP\u00a0'), `${name}: the head keeps the texts as written`);
    joined += (html.slice(at).match(/BIP\u00a0\d/g) ?? []).length;
  }
  assert.ok(joined > 16 * 14, `${joined} joined`);
});

test('DERIVED: the hashes and checksums the names of other networks rest on match their references', () => {
  for (const n of [0, 1, 55, 56, 63, 64, 65, 200]) {
    const b = randomBytes(n);
    assert.equal(hex(sha256(b)), createHash('sha256').update(b).digest('hex'), `SHA-256 of ${n} bytes`);
  }
  assert.equal(hex(keccak256(new Uint8Array())), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
  assert.equal(hex(keccak256(Buffer.from('abc'))), '4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45');
  assert.equal(crc16(Buffer.from('123456789')), 0x31c3);
  for (const s of ['A12UEL5L', 'abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw', 'split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w']) assert.equal(bech32Decode(s)?.spec, 'bech32', s);
  for (const s of ['A1LQFN3A', 'abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx']) assert.equal(bech32Decode(s)?.spec, 'bech32m', s);
  for (const s of ['A12UEL5X', 'a12UEL5L', 'abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxx', '1qzzfhee']) assert.equal(bech32Decode(s), null, s);
  // The test's own encoders, against BIP 173's address and the decoder.
  assert.equal(bech32Encode('bc', [0, ...toWords(Buffer.from('751e76e8199196d454941c45d1b3a323f1433bd6', 'hex'))]), 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4');
  assert.equal(hex(base58Decode('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA')), hex(base58Decode(base58(base58Decode('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA')))));
  assert.equal(base58check(base58Decode('1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA').subarray(0, 21)), '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA');
  // EIP-55's own vectors are Ethereum addresses; their checksums say so.
  for (const a of EIP55) assert.equal(otherChainOf(a)?.chain, 'evm', a);
});

// ---- The download page: the app, the command line, how to check them and open them.

const downloadPage = (lang) => FILES.get(`${downloadPath(lang)}index.html`).toString('utf8');
/** Real user agents and platforms, as browsers report them (navigator.userAgent, userAgentData.platform
 * or navigator.platform, maxTouchPoints). */
const AGENTS = {
  macChrome: { platform: 'macOS', userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', touchPoints: 0 },
  macSafari: { platform: 'MacIntel', userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15', touchPoints: 0 },
  macFirefox: { platform: 'MacIntel', userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:133.0) Gecko/20100101 Firefox/133.0', touchPoints: 0 },
  winChrome: { platform: 'Windows', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', touchPoints: 0 },
  winFirefox: { platform: 'Win32', userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0', touchPoints: 0 },
  linuxChrome: { platform: 'Linux', userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', touchPoints: 0 },
  linuxFirefox: { platform: 'Linux x86_64', userAgent: 'Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0', touchPoints: 0 },
  android: { platform: 'Android', userAgent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36', touchPoints: 5 },
  androidOldPlatform: { platform: 'Linux armv81', userAgent: 'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36', touchPoints: 5 },
  iphone: { platform: 'iPhone', userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1', touchPoints: 5 },
  ipadAsMac: { platform: 'MacIntel', userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15', touchPoints: 5 },
  chromebook: { platform: 'Chrome OS', userAgent: 'Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', touchPoints: 0 },
};
/** A page reduced to what web/download.js touches: the three cards, their labels and their buttons. */
function fakeDocument(html) {
  const cards = [...html.matchAll(/<li class="os" data-os="([a-z]+)">([\s\S]*?)<\/ul><\/li>/g)].map(([, os, inner]) => {
    const classes = new Set(['os']);
    const tag = { hidden: /<span class="yours-tag" hidden>/.test(inner), removeAttribute(n) { if (n === 'hidden') this.hidden = false; } };
    const buttons = [...inner.matchAll(/<a class="btn btn-secondary os-get"/g)].map(() => {
      const c = new Set(['btn', 'btn-secondary', 'os-get']);
      return { classList: { replace: (a, b) => c.has(a) && (c.delete(a), c.add(b)), contains: (x) => c.has(x) } };
    });
    return { os, classes, tag, buttons, classList: { add: (x) => classes.add(x) }, querySelector: (s) => (s === '.yours-tag' ? tag : null), querySelectorAll: (s) => (s === '.os-get' ? buttons : []) };
  });
  return { cards, querySelector: (s) => cards.find((c) => s === `.os[data-os="${c.os}"]`) ?? null };
}

test('PASSING: the download page is built in the sixteen languages, in its language, with a button for each file of the release, the commands that check them and the pictures of the app', () => {
  const app = appFiles();
  for (const lang of LANGUAGES) {
    const html = downloadPage(lang);
    const d = load(lang).download;
    const file = `${downloadPath(lang)}index.html`;
    assert.ok(html.startsWith(`<!doctype html>\n<html lang="${lang}" dir="${RTL.has(lang) ? 'rtl' : 'ltr'}">`), lang);
    assert.equal(unescaped(titleOf(html)), `${d.title}${SEPARATOR}${BRAND}`, lang);
    assert.ok(html.includes(`<h1>${shown(d.h1)}</h1>`) && html.includes(shown(d.lead)), lang);
    assert.ok(html.includes(`<meta name="description" content="${escaped(d.description)}">`), lang);
    // A card per system, in the convention's order, each with its button(s), every button a file of the release.
    assert.deepEqual(attr(html, /<li class="os" data-os="([a-z]+)">/g), ['macos', 'windows', 'linux'], lang);
    assert.deepEqual(attr(html, /<a class="btn btn-secondary os-get" href="([^"]+)">/g), app.flatMap((s) => s.files.map((f) => releaseUrl(f.file))), lang);
    for (const s of app) for (const f of s.files) assert.ok(html.includes(`<span>${escaped(d.get).replace('{kind}', `<bdi>${escaped(f.kind)}</bdi>`)}</span></a><code class="os-file">${f.file}</code>`), `${lang} ${f.file}`);
    assert.equal((html.match(/<span class="yours-tag" hidden>/g) ?? []).length, 3, lang);
    // The command line: the four programs, an archive per target.
    for (const p of PROGRAMS) assert.ok(html.includes(`<li><code>${p}</code>`), `${lang} ${p}`);
    assert.deepEqual(attr(html, /<a class="btn btn-secondary btn-sm" href="([^"]+)">/g), cliFiles().map((x) => releaseUrl(x.file)), lang);
    // How to check a file and open it, in its own words, the commands as written.
    const cmds = attr(html, /<span class="cmd">(.*?)<\/span>/g).map(unescaped);
    assert.deepEqual(cmds, [...verifyCommands().macos, ...verifyCommands().linux, ...verifyCommands().windows, ATTESTATION_COMMAND, MINISIGN_COMMAND, ...macosCommands(), ...linuxCommands()], lang);
    for (const k of ['verify_text', 'provenance_text', 'launch_text', 'launch_macos', 'launch_windows', 'launch_linux', 'need_4', 'never_1', 'never_2']) assert.ok(html.includes(shown(d[k])), `${lang} ${k}`);
    // No warning box beside the buttons (the owner's word of 2026-12-13): the check of a file is a
    // section of its own, the first launch folded (web/custody.test.mjs holds both).
    assert.ok(!/class="move-note"|<aside class="first"/.test(html), `${lang}: a warning beside the buttons`);
    // The pictures: files of the site, at the size the page declares, with their caption.
    const imgs = [...html.matchAll(/<img src="([^"]+)" width="(\d+)" height="(\d+)" alt="([^"]*)"/g)];
    assert.deepEqual(imgs.map((m) => [target(file, m[1]), Number(m[2]), Number(m[3]), unescaped(m[4])]), SHOTS.map((s) => [`shots/${s.file}`, s.width, s.height, d[s.caption]]), lang);
    for (const m of imgs) assert.ok(FILES.has(target(file, m[1])), m[1]);
    // Its structured data: the software, in its language, at its version; the way back home.
    const ld = ldOf(html);
    const sw = ld.find((x) => x['@type'] === 'SoftwareApplication');
    assert.deepEqual([sw.name, sw.url, sw.inLanguage, sw.softwareVersion, sw.downloadUrl, sw.operatingSystem, sw.offers.price], [BRAND, downloadUrl(lang), lang, RELEASE.version, LATEST, 'macOS, Windows, Linux', '0'], lang);
    assert.deepEqual(sw.screenshot, SHOTS.map((s) => `${SITE}/shots/${s.file}`));
    assert.deepEqual(ld.find((x) => x['@type'] === 'BreadcrumbList').itemListElement.map((x) => x.item), [urlOf(lang), downloadUrl(lang)], lang);
  }
});

test('PASSING: every page leads to the download page from its menu and its footer, and the home page from its section on the move', () => {
  let pages = 0;
  for (const [name, bytes] of FILES) {
    if (!name.endsWith('.html')) continue;
    const html = bytes.toString('utf8');
    const lang = html.match(/<html lang="([a-z]{2})"/)[1];
    const want = `${downloadPath(lang)}index.html`;
    const nav = html.match(/<nav class="top-nav" aria-label="([^"]+)">([\s\S]*?)<\/nav>/);
    assert.ok(nav && unescaped(nav[1]) === load(lang).header.nav, `${name}: a menu named in its language`);
    assert.equal(target(name, attr(nav[2], /<a class="nav-dl" href="([^"]+)"/g)[0]), want, name);
    assert.ok(nav[2].includes(`<span>${shown(load(lang).download.nav)}</span>`), name);
    assert.equal(target(name, html.match(/<a class="foot-dl" href="([^"]+)">/)[1]), want, name);
    pages += 1;
  }
  assert.equal(pages, (5 + ARTICLES.length) * LANGUAGES.length + 1, 'every page and the 404 page');
  for (const lang of LANGUAGES) {
    const d = load(lang).download;
    const box = page(lang).match(/<aside class="to-check to-app">[\s\S]*?<\/aside>/)[0];
    assert.ok(box.includes(shown(d.home_title)) && box.includes(shown(d.home_text)) && box.includes(shown(d.home_button)), lang);
    assert.equal(target(`${pathOf(lang)}index.html`, box.match(/href="([^"]+)"/)[1]), `${downloadPath(lang)}index.html`, lang);
    // It sits in the section on the move, after its note.
    const move = page(lang).match(/<section class="sec" id="move"[\s\S]*?<\/section>/)[0];
    assert.ok(move.indexOf('class="move-note"') < move.indexOf('class="to-check to-app"'), lang);
  }
});

test('PASSING: the download page\'s script tells macOS, Windows and Linux apart, and marks that system\'s card, its label and its button', () => {
  const want = { macChrome: 'macos', macSafari: 'macos', macFirefox: 'macos', winChrome: 'windows', winFirefox: 'windows', linuxChrome: 'linux', linuxFirefox: 'linux' };
  for (const [name, os] of Object.entries(want)) assert.equal(systemOf(AGENTS[name]), os, name);
  for (const os of ['macos', 'windows', 'linux']) {
    const doc = fakeDocument(downloadPage('en'));
    assert.equal(markSystem(doc, os), true, os);
    const card = doc.cards.find((c) => c.os === os);
    assert.ok(card.classes.has('yours') && card.tag.hidden === false && card.buttons.every((b) => b.classList.contains('btn-primary')), os);
    // The others stay as they were.
    for (const other of doc.cards.filter((c) => c !== card)) assert.ok(!other.classes.has('yours') && other.tag.hidden && other.buttons.every((b) => b.classList.contains('btn-secondary')), `${os}: ${other.os}`);
  }
});

test('BREAKING: a file name off the convention, a picture missing, altered, too heavy, of another size or not WebP, a phone, a tablet or a Chromebook, a text missing or making a promise, are refused', () => {
  // Each offered file matches one pattern of the convention, at the offered version; near misses match none.
  for (const name of offeredFiles()) {
    const hits = CONVENTION.filter((re) => re.test(name));
    assert.equal(hits.length, 1, name);
    const v = name.match(hits[0])[1];
    if (v !== undefined) assert.equal(v, RELEASE.version, name);
  }
  for (const near of ['btc-migration-kit_0.1.1_macos.dmg', 'btc-migration-kit-0.1.1_macos_universal.dmg', 'btc-migration-kit_0.1.1_windows_x64.exe', 'btc-migration-kit_0.1.1_linux_x86_64.AppImage',
    'btc-migration-kit_0.1.1_linux_amd64.rpm', 'bmk-0.1.1-x86_64-linux.tar.gz', 'bmk_0.1.1_aarch64-apple-darwin.tar.gz', 'bmk-0.1.1-x86_64-pc-windows-msvc.tar.gz', 'SHA256SUMS.txt', 'sha256sums']) {
    assert.ok(CONVENTION.every((re) => !re.test(near)), near);
  }
  // Another version gives other names, which the page does not offer.
  assert.notDeepEqual(offeredFiles('0.1.2'), offeredFiles());
  // The pictures, held to their registry: each fault named.
  assert.deepEqual(checkShots(), []);
  const real = (f) => readFileSync(join(WEB_DIR, 'shots', f));
  const has = (faults, re) => assert.ok(faults.some((f) => re.test(f)), `${re}: ${faults.join(' | ')}`);
  has(checkShots(SHOTS, (f) => { if (f === SHOTS[0].file) throw new Error('ENOENT'); return real(f); }), new RegExp(`${SHOTS[0].file} is missing`));
  has(checkShots(SHOTS, (f) => { const b = Buffer.from(real(f)); if (f === SHOTS[1].file) b[b.length - 1] ^= 1; return b; }), new RegExp(`${SHOTS[1].file} has the SHA-256`));
  has(checkShots(SHOTS, (f) => (f === SHOTS[2].file ? Buffer.concat([real(f), Buffer.alloc(SHOT_MAX_BYTES)]) : real(f))), new RegExp(`${SHOTS[2].file} weighs`));
  has(checkShots(SHOTS, (f) => (f === SHOTS[0].file ? readFileSync(join(WEB_DIR, 'og.png')) : real(f))), new RegExp(`${SHOTS[0].file} is not a WebP picture`));
  has(checkShots(SHOTS.map((s, i) => (i === 1 ? { ...s, width: s.width + 1 } : s))), new RegExp(`${SHOTS[1].file} is ${SHOTS[1].width} by ${SHOTS[1].height}, the page says ${SHOTS[1].width + 1}`));
  // A phone, a tablet that asks for the desktop pages, a Chromebook, an unknown browser: no system is guessed, no card marked.
  for (const name of ['android', 'androidOldPlatform', 'iphone', 'ipadAsMac', 'chromebook']) assert.equal(systemOf(AGENTS[name]), null, name);
  assert.equal(systemOf({}), null);
  assert.equal(systemOf({ userAgent: 'curl/8.7.1' }), null);
  const doc = fakeDocument(downloadPage('en'));
  assert.equal(markSystem(doc, null), false);
  assert.equal(markSystem(doc, 'freebsd'), false);
  assert.ok(doc.cards.every((c) => !c.classes.has('yours') && c.tag.hidden));
  // A language missing a text of the page, a text dropping its version, a promise or a press to hurry: refused.
  const copy = structuredClone(load('fr'));
  delete copy.download.get;
  has(check('fr', copy), /fr: download\.get is missing/);
  const v = structuredClone(load('de'));
  v.download.tag_version = v.download.tag_version.replace('{version}', '0.1.1');
  has(check('de', v), /de: download\.tag_version changes the placeholders/);
  for (const [lang, key, text, re] of [['en', 'lead', ' Your coins are safe.', /en: download\.lead holds/], ['es', 'need_1', ' Es urgente.', /es: download\.need_1 holds/], ['zh', 'never_3', '安全。', /zh: download\.never_3 holds/]]) {
    const c = structuredClone(load(lang));
    c.download[key] += text;
    has(check(lang, c), re);
  }
});

test('NEUTRAL: the download page carries the site\'s CSP, unchanged, loads only the site\'s files and runs only its own script and the offer of the language, which keep and send nothing', () => {
  // frame-src since 2026-12-15: YouTube's player of the home page's video, created on a click (web/video.test.mjs).
  assert.equal(csp(), "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self'; frame-src https://www.youtube-nocookie.com; connect-src 'self' https://blockstream.info https://btcscan.org https://mempool.bitaroo.net https://mempool.ninja https://mempool.space; base-uri 'none'; form-action 'none'");
  for (const lang of LANGUAGES) {
    const html = downloadPage(lang);
    const file = `${downloadPath(lang)}index.html`;
    assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="${csp()}">`), lang);
    for (const m of html.matchAll(/<(?:script|img|link)[^>]*?(?:src|href)="([^"]+)"[^>]*>/g)) {
      if (/rel="(canonical|alternate)"/.test(m[0])) continue;
      assert.ok(!/^[a-z]+:\/\//i.test(m[1]), `${lang} loads ${m[1]}`);
      assert.ok(FILES.has(target(file, m[1])), `${lang} loads ${m[1]}, which the site does not hold`);
    }
    const scripts = [...html.matchAll(/<script([^>]*)>/g)].map((m) => m[1].trim());
    const up = '../'.repeat(downloadPath(lang).split('/').filter(Boolean).length);
    assert.deepEqual(scripts, ['type="application/ld+json"', `type="module" src="${up}download.js"`, `type="module" src="${up}lang-offer.js"`], lang);
    assert.ok(!/ style=/.test(html) && !/ on[a-z]+=/.test(html), `${lang}: no inline style or handler`);
  }
  // The script asks for nothing and imports nothing: it reads what the browser says of itself.
  const script = FILES.get('download.js').toString('utf8');
  assert.equal(script, readFileSync(join(WEB_DIR, 'download.js'), 'utf8'));
  assert.ok(!/\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|\bimport\b|localStorage|document\.cookie|\.src\s*=/.test(script), 'download.js reaches nothing');
  assert.ok(!/\bfetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|localStorage|sessionStorage|document\.cookie|\.src\s*=/.test(FILES.get('lang-offer.js').toString('utf8')), 'lang-offer.js reaches nothing');
  // The pages that had no script still run none; only the download page loads download.js.
  for (const [name, bytes] of FILES) {
    if (!name.endsWith('.html')) continue;
    assert.equal(bytes.toString('utf8').includes('download.js'), /(^|\/)download\//.test(name), name);
  }
});

test('INVERSE: the download page names itself in every language, as its alternates, its language menu and the menu of every page; the same files in the same order in every language, right to left for Arabic and Hebrew only', () => {
  const files = (html) => attr(html, /<code class="os-file">([^<]+)<\/code>/g);
  const en = files(downloadPage('en'));
  assert.deepEqual(en, [...appFiles().flatMap((s) => s.files.map((f) => f.file)), ...cliFiles().map((x) => x.file)]);
  for (const lang of LANGUAGES) {
    const file = `${downloadPath(lang)}index.html`;
    const html = downloadPage(lang);
    const alternates = [...html.matchAll(/<link rel="alternate" hreflang="([^"]+)" href="([^"]+)">/g)].map((m) => [m[1], m[2]]);
    assert.deepEqual(alternates, [...LANGUAGES.map((l) => [l, downloadUrl(l)]), ['x-default', downloadUrl('en')]], lang);
    assert.ok(html.includes(`<link rel="canonical" href="${downloadUrl(lang)}">`), lang);
    const menu = [...html.matchAll(/<li><a href="([^"]+)" hreflang="([a-z]{2})" lang="[a-z]{2}"/g)].map((m) => [m[2], target(file, m[1])]);
    assert.deepEqual(menu, LANGUAGES.map((l) => [l, `${downloadPath(l)}index.html`]), lang);
    // The menu marks the page the reader is on: the download page here, the list of articles there, neither elsewhere.
    assert.ok(/<a class="nav-dl" href="[^"]+" aria-current="page">/.test(html), lang);
    assert.ok(/<a class="nav-learn" href="[^"]+">/.test(html), lang);
    assert.ok(/<a class="nav-learn" href="[^"]+" aria-current="page">/.test(learnPage(lang)) && !/<a class="nav-dl" href="[^"]+" aria-current/.test(learnPage(lang)), lang);
    // The home page's menu marks Check, and nothing else: the address check is that page.
    assert.deepEqual(attr(page(lang).match(/<nav class="top-nav"[\s\S]*?<\/nav>/)[0], /<a class="([a-z-]+)" href="[^"]+" aria-current=/g), ['nav-check'], `${lang}: the home page's menu marks Check`);
    assert.deepEqual(files(html), en, lang);
    assert.equal(html.includes('dir="rtl"'), RTL.has(lang), lang);
    // The app's own names stay in English, isolated, inside a page of any direction.
    assert.ok(html.includes('<b lang="en" dir="ltr">Migrate a wallet</b>') && html.includes('<b lang="en" dir="ltr">Custodian mode</b>'), lang);
  }
  // The same browser, seen through its older or its newer interface, is the same system.
  assert.equal(systemOf({ ...AGENTS.winChrome, platform: 'Win32' }), systemOf(AGENTS.winChrome));
  assert.equal(systemOf({ ...AGENTS.macChrome, platform: 'MacIntel' }), systemOf(AGENTS.macChrome));
  assert.equal(systemOf({ ...AGENTS.linuxChrome, platform: 'Linux x86_64' }), systemOf(AGENTS.linuxChrome));
});

test('DERIVED: the version the page offers is not older than the kit\'s; its links out lead to the release, the documentation, the code and its signing policy only; the manifest hashes its pictures; no text of it says a word the kit keeps out', () => {
  const kit = kitVersion(readFileSync(join(KIT_DIR, 'Cargo.toml'), 'utf8'));
  assert.ok(compareVersions(RELEASE.version, kit) >= 0, `the page offers ${RELEASE.version}, the kit is ${kit}`);
  assert.equal(compareVersions('0.1.10', '0.1.9') > 0, true);
  assert.equal(compareVersions('0.1.1', '0.1.1'), 0);
  const allowed = new Set([LATEST, DOCS, DOCS_ON_GITHUB, REPO, SIGNING_POLICY, AUTHORS.url, KEYS, MAINNET_PROOF.url, MAINNET_MATRIX.url, loadCensus().source.url, ...[...offeredFiles(), ...SIGNATURES].map((f) => releaseUrl(f))]);
  for (const lang of LANGUAGES) {
    const html = downloadPage(lang);
    for (const raw of attr(html, /<a [^>]*?href="([^"]+)"/g)) {
      const href = unescaped(raw);
      if (!/^https:\/\//.test(href)) continue;
      assert.ok(allowed.has(href) || href.startsWith(`${REPO}/blob/main/docs/`), `${lang} links to ${href}`);
      if (href.includes('/releases/download/')) assert.ok(href.startsWith(`${REPO}/releases/download/v${RELEASE.version}/`), href);
    }
    // No name of the authors, no em dash, no emoji, no promise against an attacker of the future.
    assert.ok(!NAMES.test(withoutAllowed(html)) && !TYPOGRAPHY.test(html) && !CLAIMS.test(html) && !QUANTUM.test(html), lang);
  }
  // The pictures, as served: WebP, at their size, light, and in the manifest with their SHA-256.
  const manifest = JSON.parse(FILES.get('manifest.json').toString('utf8'));
  for (const s of SHOTS) {
    const bytes = FILES.get(`shots/${s.file}`);
    assert.deepEqual(webpSize(bytes), [s.width, s.height], s.file);
    assert.ok(bytes.length <= SHOT_MAX_BYTES, s.file);
    const listed = manifest.files.find((f) => f.path === `shots/${s.file}`);
    assert.deepEqual([listed.bytes, listed.sha256], [bytes.length, createHash('sha256').update(bytes).digest('hex')], s.file);
  }
  for (const lang of LANGUAGES) assert.ok(manifest.files.some((f) => f.path === `${downloadPath(lang)}index.html`), lang);
});

// ---- The sums: the page says to download SHA256SUMS, and links the file itself.

/** The links of a page to a file named SHA256SUMS. */
const sumsLinks = (html) => attr(html, /<a [^>]*?href="([^"]+)"/g).map(unescaped).filter((h) => /\/SHA256SUMS$/.test(h));
/** What is wrong with a download page's link to the sums of `version`: none, several, another version's. */
function sumsFaults(html, version = RELEASE.version) {
  const want = releaseUrl(SUMS, version);
  const links = sumsLinks(html);
  const faults = links.filter((h) => h !== want).map((h) => `links ${h}, not the sums of ${version}`);
  const n = links.filter((h) => h === want).length;
  if (n === 0) faults.push(`no link to ${want}`);
  if (n > 1) faults.push(`${want} linked ${n} times`);
  return faults;
}
/** The section of a download page that says how to check a file. */
const verifyOf = (html) => html.match(/<section class="dl-sec" id="verify"[\s\S]*?<\/section>/)[0];
/** The button to the sums, as a language writes it: the files' word for a download, the file named. */
const sumsButton = (lang) => `<a class="btn btn-secondary btn-sm sums-get" href="${releaseUrl(SUMS)}">${iconSvg('download', 15)} <span>${escaped(load(lang).download.get).replace('{kind}', `<bdi>${SUMS}</bdi>`)}</span></a>`;

test('PASSING: the download page links SHA256SUMS of its release, once, where it says to download it and before the commands that read it, in the sixteen languages', () => {
  for (const lang of LANGUAGES) {
    const html = downloadPage(lang);
    const d = load(lang).download;
    assert.deepEqual(sumsFaults(html), [], lang);
    assert.deepEqual(sumsLinks(html), [`${REPO}/releases/download/v${RELEASE.version}/SHA256SUMS`], lang);
    const verify = verifyOf(html);
    const button = sumsButton(lang);
    assert.ok(verify.includes(`<p class="dl-sums">${button}</p>`), lang);
    assert.ok(d.verify_text.includes(SUMS), `${lang}: the text names the file`);
    const [said, link, commands] = [verify.indexOf(shown(d.verify_text)), verify.indexOf(button), verify.indexOf('<div class="cmd-cards">')];
    assert.ok(said > 0 && said < link && link < commands, `${lang}: the text, the link, then the commands`);
  }
});

test('BREAKING: a download page without its link to SHA256SUMS, as 0.1.1 was, or with the sums of another version or of the latest release, is refused', () => {
  const html = downloadPage('en');
  const want = releaseUrl(SUMS);
  // 0.1.1: the text said to download SHA256SUMS, and only the release's page was linked.
  const before = html.replace(/<p class="dl-sums">[\s\S]*?<\/p>\n/, '');
  assert.notEqual(before, html);
  assert.ok(before.includes(`href="${LATEST}"`) && verifyOf(before).includes('Download SHA256SUMS into the folder of your file'));
  assert.deepEqual(sumsFaults(before), [`no link to ${want}`]);
  const older = releaseUrl(SUMS, '0.1.0');
  assert.deepEqual(sumsFaults(html.replace(`href="${want}"`, `href="${older}"`)), [`links ${older}, not the sums of ${RELEASE.version}`, `no link to ${want}`]);
  const latest = `${REPO}/releases/latest/download/SHA256SUMS`;
  assert.deepEqual(sumsFaults(html.replace(`href="${want}"`, `href="${latest}"`)), [`links ${latest}, not the sums of ${RELEASE.version}`, `no link to ${want}`]);
  assert.deepEqual(sumsFaults(`${html}<a href="${want}">SHA256SUMS</a>`), [`${want} linked 2 times`]);
  // Near misses of the name are not the sums, and another version names other sums.
  for (const near of ['SHA256SUMS.txt', 'sha256sums', 'SHA256SUMS.asc']) assert.ok(CONVENTION.every((re) => !re.test(near)) && !/\/SHA256SUMS$/.test(releaseUrl(near)), near);
  assert.notEqual(releaseUrl(SUMS, '0.1.2'), want);
});

test('NEUTRAL: with the link to the sums, the eight files\' buttons and names, the links to the release\'s page and the commands stay as they were', () => {
  for (const lang of LANGUAGES) {
    const html = downloadPage(lang);
    assert.deepEqual(attr(html, /<a class="btn btn-secondary os-get" href="([^"]+)">/g), appFiles().flatMap((s) => s.files.map((f) => releaseUrl(f.file))), lang);
    assert.deepEqual(attr(html, /<a class="btn btn-secondary btn-sm" href="([^"]+)">/g), cliFiles().map((x) => releaseUrl(x.file)), lang);
    assert.deepEqual(attr(html, /<code class="os-file">([^<]+)<\/code>/g), offeredFiles().filter((f) => f !== SUMS), lang);
    // Every file of the version, and the notes, still at the release's page.
    assert.equal(attr(html, /<a [^>]*?href="([^"]+)"/g).filter((h) => h === LATEST).length, 2, lang);
    const cmds = attr(verifyOf(html), /<span class="cmd">(.*?)<\/span>/g).map(unescaped);
    assert.deepEqual(cmds, [...verifyCommands().macos, ...verifyCommands().linux, ...verifyCommands().windows, ATTESTATION_COMMAND, MINISIGN_COMMAND, ...macosCommands(), ...linuxCommands()], lang);
  }
  // The script that puts the visitor's system first marks the systems' buttons only, never the sums'.
  const html = downloadPage('en');
  const cards = html.match(/<li class="os" data-os="[a-z]+">[\s\S]*?<\/ul><\/li>/g).join('');
  assert.ok(!cards.includes('sums-get') && !verifyOf(html).includes('os-get'));
  const doc = fakeDocument(html);
  assert.ok(markSystem(doc, 'macos'));
  assert.equal(doc.cards.flatMap((c) => c.buttons).length, 4);
});

test('INVERSE: from the link back to the file: the sums the page links are those the release workflow writes over the eight files the page offers, the same link in every language', () => {
  const workflow = readFileSync(join(KIT_DIR, '.github', 'workflows', 'release.yml'), 'utf8');
  assert.match(workflow, /sha256sum \$EXPECTED > SHA256SUMS\n/);
  assert.match(workflow, /gh release upload "\$TAG" SHA256SUMS /);
  const covered = workflow.match(/EXPECTED="([^"]+)"/)[1].replaceAll('${V}', RELEASE.version).split(' ');
  assert.deepEqual([...covered].sort(), offeredFiles().filter((f) => f !== SUMS).sort());
  const en = sumsLinks(downloadPage('en'));
  for (const lang of LANGUAGES) {
    const links = sumsLinks(downloadPage(lang));
    assert.deepEqual(links, en, lang);
    const [, version, name] = links[0].match(/^https:\/\/github\.com\/btcmigrationkit\/btc-migration-kit\/releases\/download\/v(\d+\.\d+\.\d+)\/([^/]+)$/);
    assert.deepEqual([version, name], [RELEASE.version, SUMS], lang);
    assert.equal(CONVENTION.filter((re) => re.test(name)).length, 1, lang);
  }
});

test('DERIVED: every file the page offers, the sums included, has its own link at the version the page states, and the sums\' button needs no text of its own', () => {
  for (const lang of LANGUAGES) {
    const links = new Set(attr(downloadPage(lang), /<a [^>]*?href="([^"]+)"/g).map(unescaped));
    for (const f of offeredFiles()) assert.ok(links.has(releaseUrl(f)), `${lang}: ${f}`);
    const downloads = [...links].filter((h) => h.includes('/releases/download/'));
    // And the maintainer's two signatures of the sums, from 0.1.2 (web/custody.test.mjs).
    assert.deepEqual(downloads.sort(), [...offeredFiles(), ...SIGNATURES].map((f) => releaseUrl(f)).sort(), lang);
    // The files' own word for a download names the sums too: no language lacks it, none has to translate a new text.
    assert.match(load(lang).download.get, /\{kind\}/, lang);
    assert.ok(downloadPage(lang).includes(sumsButton(lang)), lang);
  }
  assert.equal(offeredFiles().length, 9);
});

// ---- The exposure counters: the census file, written at the head of the home page and in the band
// that opens the download page.

const CENSUS = loadCensus();
/** The counters' section of the home page, at the head of its main content. */
const censusOf = (html) => html.match(/<section class="census-top" id="census"[\s\S]*?<\/section>/)[0];
/** The band of the counters that opens every other page. */
const bandOf = (html) => html.match(/<section class="census-band lv-visible"[\s\S]*?<\/section>/)[0];
/** What the home page shows of the counters: per level, the satoshis it carries and the words it writes. */
function shownCensus(html) {
  const s = censusOf(html);
  const tiles = [...s.matchAll(/<li class="tally lv-([a-z]+)">([\s\S]*?)<\/li>/g)].map(([, key, inner]) => ({
    key,
    sats: Number(inner.match(/<data value="(\d+)">/)[1]),
    btc: unescaped(inner.match(/<data value="\d+">([^<]+)<\/data> BTC/)[1]),
    label: unescaped(inner.match(/<\/span>([^<]+)<\/span><b class="tally-btc">/)[1]),
    share: unescaped(inner.match(/<span class="tally-share">([\s\S]*?)<\/span>/)[1].replace(/<\/?bdi>/g, '')),
    addresses: unescaped(inner.match(/<span class="tally-addr">([\s\S]*?)<\/span>/)[1].replace(/<\/?bdi>/g, '')),
    text: unescaped(inner.match(/<span class="tally-text">([\s\S]*?)<\/span>/)[1]),
  }));
  return { section: s, tiles, height: Number(s.match(/data-height="(\d+)"/)[1]) };
}
/** What a band shows: the satoshis it carries, the words it writes, the block and where it leads. */
function shownBand(html) {
  const s = bandOf(html);
  return {
    section: s,
    sats: Number(s.match(/<data value="(\d+)">/)[1]),
    btc: unescaped(s.match(/<data value="\d+">([^<]+)<\/data> BTC/)[1]),
    share: unescaped(s.match(/<span class="band-share">([\s\S]*?)<\/span>/)[1].replace(/<\/?bdi>/g, '')),
    label: unescaped(s.match(/<span class="band-label">([^<]*)<\/span>/)[1]),
    height: Number(s.match(/data-height="(\d+)"/)[1]),
    at: unescaped(s.match(/<span class="band-at" data-height="\d+">([\s\S]*?)<\/span><a /)[1].replace(/<[^>]+>/g, '')),
    href: unescaped(s.match(/<a class="band-method" href="([^"]+)">/)[1]),
  };
}
/** The numbers as each language writes them, computed here apart from web/census.mjs. */
function written(lang, c) {
  const loc = lang === 'ar' ? 'ar-u-nu-latn' : lang;
  return {
    btc: (sats) => new Intl.NumberFormat(loc, { maximumFractionDigits: 0 }).format(Math.round(sats / 1e8)),
    share: (sats) => new Intl.NumberFormat(loc, { style: 'percent', minimumFractionDigits: 2, maximumFractionDigits: 2 }).format(sats / c.total.sats),
    many: (n) => new Intl.NumberFormat(loc, { notation: 'compact', compactDisplay: 'long', minimumSignificantDigits: 3, maximumSignificantDigits: 3 }).format(n),
    height: new Intl.NumberFormat(loc).format(c.height),
    date: new Intl.DateTimeFormat(loc, { dateStyle: 'long', timeZone: 'UTC' }).format(new Date(c.block_time)),
  };
}

test('PASSING: the home page shows the three counters of the census file in the sixteen languages, with the block, its date and the source; the download page opens with the band of the first one', () => {
  assert.deepEqual(checkCensus(CENSUS), []);
  for (const lang of LANGUAGES) {
    const dict = load(lang);
    const w = written(lang, CENSUS);
    const { section, tiles, height } = shownCensus(page(lang));
    assert.equal(height, CENSUS.height, lang);
    assert.deepEqual(tiles.map((x) => x.key), ['visible', 'spend', 'unknown'], lang);
    for (const x of tiles) {
      const level = CENSUS.levels[x.key];
      const label = labelOf(LEVELS.find((l) => l.key === x.key), dict);
      assert.deepEqual([x.sats, x.btc, x.label, x.text], [level.sats, w.btc(level.sats), label, dict.census[`${x.key}_text`]], `${lang} ${x.key}`);
      assert.equal(x.share, dict.census.share.replace('{p}', w.share(level.sats)), `${lang} ${x.key}`);
      assert.equal(x.addresses, dict.census.addresses.replace('{n}', w.many(level.scripts)), `${lang} ${x.key}`);
    }
    // Above the counters the block and its date; under them, in the method, what is counted, the
    // sentence that says the first figure is a minimum and the second a maximum, then the source.
    const at = section.match(/<p class="census-at">[\s\S]*?<\/p>/)[0];
    assert.ok(at.includes(`<bdi>${w.height}</bdi>`) && at.includes(`<time datetime="${CENSUS.block_time}">${escaped(w.date)}</time>`), lang);
    assert.ok(section.indexOf('class="census-at"') < section.indexOf('<ul class="census"'), `${lang}: the block above the counters`);
    const method = section.match(/<details class="census-method"><summary>([\s\S]*?)<\/summary>\n<div class="census-more" id="census-method">([\s\S]*?)<\/div><\/details>/);
    assert.ok(method && method[1].startsWith(shown(dict.census.method)), `${lang}: the method, named`);
    assert.ok(method[2].includes(`<p class="census-text">${shown(dict.census.text)}</p>`) && method[2].includes(`<span>${shown(dict.census.note)}</span>`), lang);
    const source = method[2].match(/<p class="census-source">([\s\S]*?)<\/p>/)[1];
    assert.ok(source.includes(`<bdi>${w.height}</bdi>`) && source.includes(`<time datetime="${CENSUS.block_time}">${escaped(w.date)}</time>`), lang);
    assert.ok(source.includes(`<a href="${CENSUS.source.url}">${shown(dict.census.source_name)}</a>`) && source.includes('CC0'), lang);
    // The download page: the band, in the language of the page, leading to the method on the home page.
    const band = shownBand(downloadPage(lang));
    assert.deepEqual([band.sats, band.btc, band.share, band.label, band.height], [CENSUS.levels.visible.sats, w.btc(CENSUS.levels.visible.sats), dict.census.share.replace('{p}', w.share(CENSUS.levels.visible.sats)), dict.levels.visible_short, CENSUS.height], lang);
    assert.equal(band.at, dict.census.at.replace('{height}', w.height).replace('{date}', w.date), lang);
    assert.equal(target(`${downloadPath(lang)}index.html`, band.href), `${pathOf(lang)}index.html`, lang);
    assert.equal(band.href.split('#')[1], 'census-method', lang);
  }
  // The file is served as it is read.
  assert.equal(FILES.get('data/exposure-census.json').toString('utf8'), readFileSync(CENSUS_FILE, 'utf8'));
});

test('BREAKING: a census whose levels do not add up, of another network, under a closed licence, without a source or with a count that is not whole is refused and stops the build; a text of fear is refused in any language', () => {
  const has = (faults, re) => assert.ok(faults.some((f) => re.test(f)), `${re}: ${faults.join(' | ')}`);
  const altered = (fn) => {
    const c = structuredClone(CENSUS);
    fn(c);
    return c;
  };
  has(checkCensus(altered((c) => { c.levels.visible.sats += 1; })), /the levels add up to \d+ sats, the total says/);
  has(checkCensus(altered((c) => { c.levels.spend.scripts -= 1; })), /the levels add up to \d+ scripts/);
  has(checkCensus(altered((c) => { c.levels.unknown.outputs += 1; })), /the levels add up to \d+ outputs/);
  has(checkCensus(altered((c) => { c.network = 'testnet4'; })), /the network is testnet4/);
  has(checkCensus(altered((c) => { c.source.license = 'All rights reserved'; })), /the licence All rights reserved does not let the site show/);
  has(checkCensus(altered((c) => { delete c.source.url; })), /no https address/);
  has(checkCensus(altered((c) => { c.levels.visible.scripts = 16.7e6 + 0.5; })), /a count scripts is not a whole number/);
  has(checkCensus(altered((c) => { c.height = -1; })), /is not a block/);
  has(checkCensus(altered((c) => { c.block_time = '8 November 2026'; })), /is not a UTC time/);
  has(checkCensus(altered((c) => { c.schema = 'exposure-stats/1'; })), /the schema is exposure-stats\/1/);
  has(checkCensus(altered((c) => { c.levels.hidden = c.levels.unknown; delete c.levels.unknown; })), /a count|the levels are/);
  // The build stops on such a file, and writes no page.
  const out = join(mkdtempSync(join(tmpdir(), 'bmk-web-census-')), 'dist');
  assert.throws(() => build(out, { census: altered((c) => { c.levels.visible.sats += 1; }) }), /census: the levels add up/);
  rmSync(join(out, '..'), { recursive: true, force: true });
  // Words of fear, in a counter's text or anywhere on the site's pages, in any language: refused.
  for (const [lang, key, text] of [['en', 'note', ' These coins are vulnerable.'], ['fr', 'visible_text', ' Ces bitcoins sont à risque.'], ['de', 'spend_text', ' Sie sind gefährdet.'],
    ['ru', 'note', ' Они уязвимы.'], ['ja', 'visible_text', 'リスクがあります。'], ['ko', 'note', ' 취약합니다.'], ['he', 'note', ' הם בסיכון.'], ['hi', 'note', ' ये असुरक्षित हैं।']]) {
    const c = structuredClone(load(lang));
    c.census[key] += text;
    has(check(lang, c), new RegExp(`${lang}: census\\.${key} holds`));
  }
});

test('NEUTRAL: another census changes the counters\' section and the band only: the address check, its script, its data and the CSP stay as they are; no script reads the figures', () => {
  const other = structuredClone(CENSUS);
  other.height = CENSUS.height + 4321;
  other.block_time = '2026-12-13T00:52:00Z';
  other.levels.visible.sats += 5e12;
  other.levels.spend.sats -= 5e12;
  assert.deepEqual(checkCensus(other), []);
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  const learnTemplate = readFileSync(join(WEB_DIR, 'learn.html'), 'utf8');
  const strip = (html) => html.replace(/<section class="census-top" id="census"[\s\S]*?<\/section>/, '').replace(/<section class="census-band lv-visible"[\s\S]*?<\/section>/, '');
  for (const lang of LANGUAGES) {
    const a = renderPage(lang, template, '00', '0.8.1', ARTICLES, CENSUS);
    const b = renderPage(lang, template, '00', '0.8.1', ARTICLES, other);
    assert.notEqual(a, b, lang);
    assert.equal(strip(a), strip(b), lang);
    const [da, db] = [renderDownload(lang, learnTemplate, CENSUS), renderDownload(lang, learnTemplate, other)];
    assert.notEqual(da, db, lang);
    assert.equal(strip(da), strip(db), lang);
    assert.equal(strip(renderHub(lang, learnTemplate, ARTICLES, CENSUS)), strip(renderHub(lang, learnTemplate, ARTICLES, other)), lang);
    // The figures are in the page, not in its data for the script.
    assert.ok(!JSON.stringify(pageData(lang)).includes(String(CENSUS.levels.visible.sats)), lang);
    assert.ok(page(lang).includes(`content="${csp()}"`), lang);
  }
  for (const f of ['app.js', 'model.js', 'download.js']) assert.ok(!FILES.get(f).toString('utf8').includes('census'), `${f} reads the figures`);
});

test('INVERSE: from the file to the pages and from the pages back to the file: the same values, their sum the total', () => {
  for (const lang of LANGUAGES) {
    const { tiles, height } = shownCensus(page(lang));
    const back = Object.fromEntries(tiles.map((x) => [x.key, x.sats]));
    assert.deepEqual(back, Object.fromEntries(LEVELS.map((l) => [l.key, CENSUS.levels[l.key].sats])), lang);
    assert.equal(tiles.reduce((n, x) => n + x.sats, 0), CENSUS.total.sats, lang);
    assert.equal(height, CENSUS.height, lang);
    // The band of the download page carries the home page's first counter.
    const band = shownBand(downloadPage(lang));
    assert.deepEqual([band.sats, band.btc, band.height], [tiles[0].sats, tiles[0].btc, height], lang);
  }
  // A census whose first two levels are swapped shows them swapped, under the same words; the band follows.
  const swapped = structuredClone(CENSUS);
  [swapped.levels.visible, swapped.levels.spend] = [swapped.levels.spend, swapped.levels.visible];
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  const s = shownCensus(renderPage('en', template, '00', '0.8.1', ARTICLES, swapped)).tiles;
  assert.deepEqual([s[0].sats, s[1].sats, s[0].label], [CENSUS.levels.spend.sats, CENSUS.levels.visible.sats, load('en').levels.visible_short]);
  assert.equal(shownBand(renderDownload('en', readFileSync(join(WEB_DIR, 'learn.html'), 'utf8'), swapped)).sats, CENSUS.levels.spend.sats);
  // English, read back as numbers: the shares of the page are the file's, to two decimals.
  const en = shownCensus(page('en')).tiles;
  for (const x of en) assert.equal(Number(x.share.match(/[\d.]+/)[0]), Math.round((CENSUS.levels[x.key].sats / CENSUS.total.sats) * 10000) / 100, x.key);
});

test('DERIVED: the totals and the shares hold, each language writes the numbers its own way, the source and the date are always shown, and no counter says a word the kit keeps out', () => {
  const sats = LEVELS.map((l) => CENSUS.levels[l.key].sats);
  const shares = sats.map((x) => Math.round((x / CENSUS.total.sats) * 10000));
  assert.ok(Math.abs(shares.reduce((a, b) => a + b, 0) - 10000) <= 1, `${shares}`);
  assert.deepEqual(shares.map((x) => x / 100), [35.63, 64.36, 0.01]);
  assert.deepEqual(sats.map((x) => Math.round(x / 1e8)), [7164754, 12941835, 2618]);
  assert.ok(CENSUS.total.sats <= 21e6 * 1e8 && CENSUS.total.sats > 19.9e6 * 1e8);
  // What the census is built from, and under which licence: the source names its file, the BIP 362 version the counters follow.
  assert.deepEqual([CENSUS.source.license, CENSUS.bip362, CENSUS.height], ['CC0-1.0', '0.8.1', 975019]);
  assert.match(CENSUS.source.url, /^https:\/\/github\.com\/duncan0k\/btc-exposure-index\/blob\/[0-9a-f]{40}\/results\/975019\/utxo-census-stats\.json$/);
  // The file names no address and no transaction: its only 32-byte values are the block and the source file.
  const raw = readFileSync(CENSUS_FILE, 'utf8');
  assert.deepEqual([...raw.matchAll(/[0-9a-f]{64}/g)].map((m) => m[0]).sort(), [CENSUS.block_hash, CENSUS.source.sha256].sort());
  assert.ok(!/\b(bc1|tb1|bcrt1)[a-z0-9]{8,}|\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/.test(raw));
  for (const lang of LANGUAGES) {
    const dict = load(lang);
    const w = written(lang, CENSUS);
    // Each language's own digits and separators: the numbers of the page are those of Intl in that language.
    const { tiles, section } = shownCensus(page(lang));
    assert.deepEqual(tiles.map((x) => x.btc), sats.map(w.btc), lang);
    assert.ok(section.includes(w.height) && section.includes(escaped(w.date)), lang);
    // The words of the counters: no fear, no promise, no quantum, no em dash.
    for (const [k, v] of Object.entries(dict.census)) {
      for (const re of [...FEAR, ...SAFETY, QUANTUM, ...URGENCY, TYPOGRAPHY]) assert.ok(!re.test(v), `${lang} census.${k}: ${re}`);
    }
    // Placeholders kept: every language says the share, the addresses, the block, the date and the source.
    for (const [k, ph] of [['share', '{p}'], ['addresses', '{n}'], ['source', '{height}'], ['source', '{date}'], ['source', '{link}'], ['at', '{height}'], ['at', '{date}']]) assert.ok(dict.census[k].includes(ph), `${lang} ${k} ${ph}`);
  }
});

// ---- A paste read as a whole: a recovery phrase written one word per line.

const WORDS = ['abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'about'];
const PHRASE_PASTES = {
  numbered: WORDS.map((w, i) => `${i + 1}. ${w}`).join('\n'),
  plain: WORDS.join('\n'),
  crlf: WORDS.join('\r\n'),
  capitals: WORDS.join('\n').toUpperCase(),
  spaced: `\n  ${WORDS.join('  \n  ')}  \n\n`,
};
const LISTS = {
  examples: [BITCOIN[3], BITCOIN[2], BITCOIN[0]].join('\n'),
  faults: [BITCOIN[3], 'not-an-address', BITCOIN[5], BITCOIN[2]].join('\n'),
  words: 'hello\nworld\nthis\nis\nnot\na\nphrase\nat\nall\nfor\nsure\nok',
  eleven: WORDS.slice(0, 11).join('\n'),
};

test('PASSING: a recovery phrase written one word per line, numbered or not, is named a secret by the page', () => {
  for (const [name, text] of Object.entries(PHRASE_PASTES)) assert.equal(pasteIsSecret(text, parse_addresses), true, name);
});

test('BREAKING: the page refuses a phrase written one word per line as one secret and adds none of its lines', () => {
  const app = readFileSync(join(WEB_DIR, 'app.js'), 'utf8');
  const add = app.slice(app.indexOf('function add(lines)'), app.indexOf('function stepsBar()'));
  // The whole paste is read before its lines, and a secret ends the reading before any line is added.
  const whole = add.indexOf('if (pasteIsSecret(lines, parse_addresses))');
  const refuse = add.indexOf("refuse('secret');", whole);
  const out = add.indexOf('return added;', refuse);
  const loop = add.indexOf('for (const line of pasteLines(lines))');
  assert.ok(whole > 0 && refuse > whole && out > refuse && loop > out, 'the paste is read whole, then line by line');
  assert.ok(!/state\.items\.push/.test(add.slice(0, loop)), 'nothing is added before the lines');
  // Each line alone says only "not a Bitcoin address": that is what the page said before.
  for (const line of pasteLines(PHRASE_PASTES.numbered)) assert.equal(readAddress(line, parse_addresses).refusal, 'not_address', line);
});

test('NEUTRAL: a list of addresses, a list with faults, a single line and words that are no phrase are read line by line as before', () => {
  for (const [name, text] of Object.entries(LISTS)) assert.equal(pasteIsSecret(text, parse_addresses), false, name);
  assert.equal(pasteIsSecret(BITCOIN[2], parse_addresses), false, 'one line is read as one line');
  assert.equal(pasteIsSecret(WORDS.join(' '), parse_addresses), false, 'a phrase on one line is the line reading\'s to refuse');
  assert.deepEqual(pasteLines(LISTS.faults), [BITCOIN[3], 'not-an-address', BITCOIN[5], BITCOIN[2]]);
  assert.deepEqual(pasteLines('# my cold wallet\n\n  bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu  \n'), ['bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu']);
});

test('INVERSE: a phrase across lines and the same phrase on one line get the same refusal', () => {
  for (const [name, text] of Object.entries(PHRASE_PASTES)) {
    assert.deepEqual(readAddress(pasteLines(text).join(' '), parse_addresses), { refusal: 'secret' }, name);
    assert.equal(pasteIsSecret(text, parse_addresses), readAddress(pasteLines(text).join(' '), parse_addresses).refusal === 'secret', name);
  }
});

test('DERIVED: nothing of a pasted phrase is repeated: the refusal holds no word of it, nor does what the module said', () => {
  const said = [];
  const listening = (text, network) => {
    try {
      return parse_addresses(text, network);
    } catch (e) {
      said.push(String(e?.message ?? e));
      throw e;
    }
  };
  for (const text of Object.values(PHRASE_PASTES)) {
    assert.equal(pasteIsSecret(text, listening), true);
    const refusal = readAddress(pasteLines(text).join(' '), listening);
    assert.ok(!/abandon|about/i.test(JSON.stringify(refusal)), JSON.stringify(refusal));
  }
  assert.ok(said.length > 0 && said.every((m) => !/abandon|about/i.test(m) && /recovery phrase|secret|private key/i.test(m)), said.join(' | '));
  for (const lang of LANGUAGES) assert.ok(!/abandon/i.test(load(lang).dyn.secret), lang);
});

// ---- The link to the code signing policy, in the footer every page shares.

/** The footer of a page, '' when it has none. */
const footerOf = (html) => html.match(/<footer class="site-foot">[\s\S]*?<\/footer>/)?.[0] ?? '';
/** The footer's links to the code signing policy, as [address, words]. */
const signingLinks = (html) => [...footerOf(html).matchAll(/<a class="foot-signing" href="([^"]*)">([^<]*)<\/a>/g)].map((m) => [unescaped(m[1]), unescaped(m[2])]);
/** What is wrong with a page's link to the code signing policy, in `lang`: none in the footer, several,
 * one outside it, another address, other words. */
function signingFaults(html, lang) {
  const words = load(lang).footer.signing_policy;
  const links = signingLinks(html);
  const faults = [];
  if (links.length === 0) faults.push('no link to the code signing policy');
  if (links.length > 1) faults.push(`the code signing policy linked ${links.length} times`);
  for (const [href, text] of links) {
    if (href !== SIGNING_POLICY) faults.push(`links ${href}, not the code signing policy`);
    if (text !== words) faults.push(`names it "${text}", not "${words}"`);
  }
  // The page for custodians names the policy among its evidence, once, in its card (web/custody.test.mjs).
  const card = (html.match(/<li class="cu-proof">[\s\S]*?<\/li>/g) ?? []).filter((c) => c.includes(`href="${SIGNING_POLICY}"`)).length;
  const everywhere = attr(html, /<a [^>]*?href="([^"]*)"/g).map(unescaped).filter((h) => h === SIGNING_POLICY).length - Math.min(card, 1);
  const inFooter = links.filter(([href]) => href === SIGNING_POLICY).length;
  if (everywhere > inFooter) faults.push('the code signing policy linked outside the footer');
  return faults;
}
/** The link as a language's pages write it, the space before it included. */
const signingLink = (lang) => ` <a class="foot-signing" href="${SIGNING_POLICY}">${escaped(load(lang).footer.signing_policy)}</a>`;

test('PASSING: the home page, the download page and the list of articles link the code signing policy from their footer, once, named in their language, in the sixteen languages; every article and the 404 page too', () => {
  assert.equal(SIGNING_POLICY, 'https://github.com/btcmigrationkit/btc-migration-kit/blob/main/CODE-SIGNING-POLICY.md');
  for (const lang of LANGUAGES) {
    const dict = load(lang);
    for (const [where, html] of [['home', page(lang)], ['download', downloadPage(lang)], ['learn', learnPage(lang)]]) {
      assert.deepEqual(signingFaults(html, lang), [], `${lang} ${where}`);
      assert.deepEqual(signingLinks(html), [[SIGNING_POLICY, dict.footer.signing_policy]], `${lang} ${where}`);
      // It ends the license line, before the links to the pages and to the code.
      const foot = footerOf(html);
      assert.ok(foot.includes(`<span>${shown(dict.footer.line)}${signingLink(lang)}</span>`), `${lang} ${where}: at the end of the license line`);
      assert.ok(foot.indexOf('class="foot-signing"') < foot.indexOf('class="foot-dl"') && foot.indexOf('class="foot-dl"') < foot.indexOf('class="foot-repo"'), `${lang} ${where}`);
    }
  }
  let pages = 0;
  for (const [name, bytes] of FILES) {
    if (!name.endsWith('.html')) continue;
    const html = bytes.toString('utf8');
    assert.deepEqual(signingFaults(html, html.match(/<html lang="([a-z]{2})"/)[1]), [], name);
    pages += 1;
  }
  assert.equal(pages, (5 + ARTICLES.length) * LANGUAGES.length + 1, 'every page and the 404 page');
});

test('BREAKING: a page without the link to the code signing policy, with a link to anything else, with it twice, outside the footer or in other words, is refused; so is a language without its text', () => {
  const html = downloadPage('en');
  const link = signingLink('en');
  assert.ok(html.includes(link));
  // The pages as they were before this link: refused, each one.
  for (const [where, p] of [['download', html], ['home', page('en')], ['learn', learnPage('en')], ['ar home', page('ar')], ['he download', downloadPage('he')]]) {
    const lang = where.startsWith('ar') ? 'ar' : where.startsWith('he') ? 'he' : 'en';
    const before = p.replace(signingLink(lang), '');
    assert.notEqual(before, p, where);
    assert.deepEqual(signingFaults(before, lang), ['no link to the code signing policy'], where);
  }
  // A link to anything else than the policy on main.
  const others = [
    REPO,
    `${REPO}/blob/main/README.md`,
    `${REPO}/blob/main/docs/RELEASING.md`,
    `${REPO}/blob/main/docs/CODE-SIGNING-POLICY.md`,
    `${REPO}/blob/dev/CODE-SIGNING-POLICY.md`,
    `${REPO}/raw/main/CODE-SIGNING-POLICY.md`,
    'https://github.com/someone/btc-migration-kit/blob/main/CODE-SIGNING-POLICY.md',
    SIGNING_POLICY.replace('https://github.com/', 'https://github.com.example/'),
    SIGNING_POLICY.replace('https:', 'http:'),
    `${SITE}/CODE-SIGNING-POLICY.md`,
    LATEST,
    '',
  ];
  for (const wrong of others) {
    assert.deepEqual(signingFaults(html.replace(`href="${SIGNING_POLICY}"`, `href="${escaped(wrong)}"`), 'en'), [`links ${wrong}, not the code signing policy`], wrong || 'an empty address');
  }
  // Twice, outside the footer, or in another language's words.
  assert.deepEqual(signingFaults(html.replace(link, `${link}${link}`), 'en'), ['the code signing policy linked 2 times']);
  const moved = html.replace(link, '').replace('</main>', `<p><a href="${SIGNING_POLICY}">Code signing policy</a></p></main>`);
  assert.deepEqual(signingFaults(moved, 'en'), ['no link to the code signing policy', 'the code signing policy linked outside the footer']);
  const fr = load('fr').footer.signing_policy;
  assert.deepEqual(signingFaults(html.replace(`>${load('en').footer.signing_policy}</a>`, `>${fr}</a>`), 'en'), [`names it "${fr}", not "Code signing policy"`]);
  assert.deepEqual(signingFaults(downloadPage('ar'), 'he'), [`names it "${load('ar').footer.signing_policy}", not "${load('he').footer.signing_policy}"`]);
  // A language without the text, or with an empty one, is refused by its check; the build asks for it.
  const has = (faults, re) => assert.ok(faults.some((f) => re.test(f)), `${re}: ${faults.join(' | ')}`);
  const missing = structuredClone(load('ar'));
  delete missing.footer.signing_policy;
  has(check('ar', missing), /ar: footer\.signing_policy is missing/);
  const empty = structuredClone(load('he'));
  empty.footer.signing_policy = ' ';
  has(check('he', empty), /he: footer\.signing_policy is empty/);
  const promise = structuredClone(load('de'));
  promise.footer.signing_policy += ' (sicher)';
  has(check('de', promise), /de: footer\.signing_policy holds/);
  assert.throws(() => renderPage('en', '<a href="{{signing_policy}}">{{t:footer.signing}}</a>', '00', '0.8.1'), /no text footer\.signing/);
});

test('NEUTRAL: the link changes the footer only: without it each page is the page as it was, byte for byte; the eight files\' links, the sums\' link, the counters and the CSP stay as they were', () => {
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  const learnTemplate = readFileSync(join(WEB_DIR, 'learn.html'), 'utf8');
  const anchor = ' <a class="foot-signing" href="{{signing_policy}}">{{t:footer.signing_policy}}</a>';
  assert.ok(template.includes(anchor) && learnTemplate.includes(anchor));
  const [bareHome, bareLearn] = [template.replace(anchor, ''), learnTemplate.replace(anchor, '')];
  const v = RELEASE.version;
  const eight = [`btc-migration-kit_${v}_macos_universal.dmg`, `btc-migration-kit_${v}_windows_x64-setup.exe`, `btc-migration-kit_${v}_linux_amd64.AppImage`, `btc-migration-kit_${v}_linux_amd64.deb`,
    `bmk-${v}-aarch64-apple-darwin.tar.gz`, `bmk-${v}-x86_64-apple-darwin.tar.gz`, `bmk-${v}-x86_64-unknown-linux-gnu.tar.gz`, `bmk-${v}-x86_64-pc-windows-msvc.zip`];
  const rel = (f) => `https://github.com/btcmigrationkit/btc-migration-kit/releases/download/v${v}/${f}`;
  const tally = LEVELS.map((l) => [l.key, CENSUS.levels[l.key].sats]);
  for (const lang of LANGUAGES) {
    const link = signingLink(lang);
    assert.equal(renderPage(lang, template, '00', '0.8.1').replace(link, ''), renderPage(lang, bareHome, '00', '0.8.1'), `${lang} home`);
    assert.equal(renderDownload(lang, learnTemplate).replace(link, ''), renderDownload(lang, bareLearn), `${lang} download`);
    assert.equal(renderHub(lang, learnTemplate).replace(link, ''), renderHub(lang, bareLearn), `${lang} learn`);
    const html = downloadPage(lang);
    // The eight files, then the sums, at the release's version, and no other file of a release.
    assert.deepEqual([...attr(html, /<a class="btn btn-secondary os-get" href="([^"]+)">/g), ...attr(html, /<a class="btn btn-secondary btn-sm" href="([^"]+)">/g)], eight.map(rel), lang);
    assert.deepEqual(sumsLinks(html), [rel('SHA256SUMS')], lang);
    const downloads = attr(html, /<a [^>]*?href="([^"]+)"/g).map(unescaped).filter((h) => h.includes('/releases/download/'));
    assert.deepEqual(downloads.sort(), [...eight, 'SHA256SUMS', ...SIGNATURES].map(rel).sort(), lang);
    // The counters of the census file, on the home page, and the band of the first on the download page.
    assert.deepEqual(shownCensus(page(lang)).tiles.map((x) => [x.key, x.sats]), tally, lang);
    assert.equal(shownBand(html).sats, tally[0][1], lang);
    // The page itself holds no link to the policy: only its footer does; the CSP is the site's.
    assert.ok(!html.match(/<main[^>]*>[\s\S]*?<\/main>/)[0].includes('CODE-SIGNING-POLICY') && !page(lang).match(/<main>[\s\S]*?<\/main>/)[0].includes('CODE-SIGNING-POLICY'), lang);
    assert.ok(html.includes(`<meta http-equiv="Content-Security-Policy" content="${csp()}">`) && page(lang).includes(`content="${csp()}"`), lang);
  }
});

test('INVERSE: from the link back to the file: CODE-SIGNING-POLICY.md, tracked at the root of the repository the link leads into, titled with the link\'s words, covering the files the download page offers; one address from the sixteen languages', () => {
  const prefix = `${REPO}/blob/main/`;
  assert.ok(SIGNING_POLICY.startsWith(prefix));
  const path = SIGNING_POLICY.slice(prefix.length);
  assert.equal(path, 'CODE-SIGNING-POLICY.md');
  assert.ok(existsSync(join(KIT_DIR, path)), `${path} is not in the repository`);
  assert.equal(execFileSync('git', ['-C', KIT_DIR, 'ls-files', '--error-unmatch', path], { encoding: 'utf8' }).trim(), path, `${path} is not tracked`);
  const policy = readFileSync(join(KIT_DIR, path), 'utf8');
  assert.equal(policy.split('\n')[0], `# ${load('en').footer.signing_policy}`);
  assert.ok(policy.includes(`(${REPO})`), 'the policy names the repository the link leads into');
  // The files it says are signed, at the page's version, are files the download page offers.
  const v = RELEASE.version;
  const named = [...policy.matchAll(/`(btc-migration-kit_X\.Y\.Z_[^`]+)`/g)].map((m) => m[1].replace('X.Y.Z', v));
  assert.deepEqual(named, [`btc-migration-kit_${v}_macos_universal.dmg`, `btc-migration-kit_${v}_windows_x64-setup.exe`]);
  for (const f of named) assert.ok(offeredFiles().includes(f) && downloadPage('en').includes(`href="${releaseUrl(f)}"`), f);
  for (const kind of ['.AppImage', '.deb', SUMS]) assert.ok(policy.includes(kind) && offeredFiles().some((f) => f.endsWith(kind)), kind);
  // From every language's pages, the same address.
  const targets = new Set(LANGUAGES.flatMap((l) => [page(l), downloadPage(l), learnPage(l)].flatMap((h) => signingLinks(h).map(([href]) => href))));
  assert.deepEqual([...targets], [SIGNING_POLICY]);
  // And the repository's own way to it: the README links the same file.
  assert.ok(readFileSync(join(KIT_DIR, 'README.md'), 'utf8').includes(`(${path})`));
});

test('DERIVED: the sixteen languages have the text, each its own, in its own script, with no word the kit keeps out; no page and no file of the site names SignPath', () => {
  const en = load('en').footer.signing_policy;
  const SCRIPT = { ru: /\p{Script=Cyrillic}/u, ja: /\p{Script=Katakana}/u, ko: /\p{Script=Hangul}/u, zh: /\p{Script=Han}/u, ar: /\p{Script=Arabic}/u, he: /\p{Script=Hebrew}/u, hi: /\p{Script=Devanagari}/u };
  for (const lang of LANGUAGES) {
    const text = load(lang).footer.signing_policy;
    assert.equal(typeof text, 'string', `${lang}: footer.signing_policy`);
    assert.ok(text.trim() === text && text.length > 0, lang);
    if (lang !== 'en') assert.notEqual(text, en, `${lang}: translated`);
    assert.ok((SCRIPT[lang] ?? /^[\p{Script=Latin}\s]+$/u).test(text), `${lang}: in its own script`);
    assert.deepEqual(check(lang), [], lang);
    for (const re of [...FEAR, ...SAFETY, QUANTUM, ...URGENCY, TYPOGRAPHY, CLAIMS, NAMES]) assert.ok(!re.test(text), `${lang}: ${re}`);
  }
  assert.equal(new Set(LANGUAGES.map((l) => load(l).footer.signing_policy)).size, LANGUAGES.length);
  // Right to left for Arabic and Hebrew: the link sits in a page that says so.
  for (const lang of LANGUAGES) assert.equal(/^<!doctype html>\n<html lang="[a-z]{2}" dir="rtl">/.test(downloadPage(lang)), RTL.has(lang), lang);
  // SignPath: on no page and in no file the site serves, nor in its texts, until it accepts the project.
  const SIGNPATH = /\bsign\s?path\b/i;
  for (const near of ['SignPath', 'SignPath Foundation', 'signpath.io', 'Sign Path']) assert.ok(SIGNPATH.test(near), near);
  for (const [name, bytes] of FILES) {
    if (!/\.(html|js|css|xml|txt|json|svg)$/.test(name) || name.startsWith('pkg/')) continue;
    assert.ok(!SIGNPATH.test(bytes.toString('utf8')), `${name} names SignPath`);
  }
  for (const lang of LANGUAGES) {
    for (const file of [join(WEB_DIR, 'i18n', `${lang}.json`), join(WEB_DIR, 'i18n', 'learn', `${lang}.json`)]) assert.ok(!SIGNPATH.test(readFileSync(file, 'utf8')), file);
  }
  // The policy names it, and stays where the link leads: the check above is not empty.
  assert.ok(SIGNPATH.test(readFileSync(join(KIT_DIR, 'CODE-SIGNING-POLICY.md'), 'utf8')));
  // The manifest hashes every page as served, the link included.
  const manifest = JSON.parse(FILES.get('manifest.json').toString('utf8'));
  for (const lang of LANGUAGES) {
    for (const file of [`${pathOf(lang)}index.html`, `${downloadPath(lang)}index.html`, `${learnPath(lang)}index.html`]) {
      assert.equal(manifest.files.find((f) => f.path === file)?.sha256, createHash('sha256').update(FILES.get(file)).digest('hex'), file);
    }
  }
});

// ---- A trap of the WebAssembly module (BMK-SURF-19).

/** A module export that traps, as one built with panic = "abort" does on a panic. */
const trappingExport = () => {
  throw new WebAssembly.RuntimeError('unreachable');
};

/** A guarded export and the traps it reported: `moduleFunction` behind guardTraps, as the pages wrap theirs. */
function watchedExport(moduleFunction) {
  const traps = [];
  const guarded = guardTraps(moduleFunction, (error) => traps.push(error));
  return { guarded, traps };
}

test('PASSING: a refusal the module returns leaves the module in use and is still said as before', () => {
  const { guarded, traps } = watchedExport(parse_addresses);
  assert.equal(readAddress('hello', guarded).refusal, 'not_address');
  assert.equal(isModuleTrap(new Error('input refused')), false);
  assert.deepEqual(traps, []);
});

test('BREAKING: after a trap of the module the page puts it out of use, and the trap is never said as "not an address"', () => {
  const { guarded, traps } = watchedExport(trappingExport);
  assert.throws(() => readAddress('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', guarded), WebAssembly.RuntimeError);
  assert.equal(traps.length, 1);
  assert.equal(isModuleTrap(traps[0]), true);
  assert.throws(() => pasteIsSecret('one\ntwo', guarded), WebAssembly.RuntimeError, 'a paste read whole meets the trap too');
});

test('NEUTRAL: a call that returns is returned unchanged, the module left in use', () => {
  const { guarded, traps } = watchedExport(parse_addresses);
  const address = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
  assert.equal(guarded(address, 'bitcoin'), parse_addresses(address, 'bitcoin'));
  assert.deepEqual(readAddress(address, guarded), readAddress(address, parse_addresses));
  assert.deepEqual(traps, []);
});

test('INVERSE: the /bip-362/ page reads its text the same way: a trap is not refused as "not a script"', () => {
  const { guarded, traps } = watchedExport(trappingExport);
  assert.throws(() => readInput('0014751e76e8199196d454941c45d1b3a323f1433bd6', guarded), WebAssembly.RuntimeError);
  assert.equal(traps.length, 1);
});

test('DERIVED: both pages call the module only through guarded exports, and putting it out of use stops adding and checking', () => {
  const pages = { 'app.js': ['classify_address', 'parse_addresses', 'scan_address_list'], 'bip362.js': ['classify_script', 'parse_addresses'] };
  for (const [file, exportsCalled] of Object.entries(pages)) {
    const script = readFileSync(join(WEB_DIR, file), 'utf8');
    for (const name of exportsCalled) {
      assert.ok(script.includes(`as module${name.split('_').map((word) => word[0].toUpperCase() + word.slice(1)).join('')},`), `${file}: ${name} imported under another name`);
      assert.match(script, new RegExp(`^const ${name} = guardTraps\\(module\\w+, moduleLost\\);$`, 'm'), `${file}: ${name} guarded`);
    }
    const moduleLost = script.slice(script.indexOf('function moduleLost()'), script.indexOf('\n}\n', script.indexOf('function moduleLost()')));
    assert.match(moduleLost, /state\.ready = false;/, `${file}: the module is out of use`);
    assert.match(moduleLost, /showModuleFailed\(\);/, `${file}: the banner says it failed`);
  }
  const app = readFileSync(join(WEB_DIR, 'app.js'), 'utf8');
  assert.match(app, /const canCheck = state\.ready && !state\.busy;/, 'the check waits for a module in use');
  assert.match(app, /if \(!state\.ready\) return added;/, 'so does the adding');
});
