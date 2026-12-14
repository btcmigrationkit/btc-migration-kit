// The page on BIP 362 (/bip-362/): web/build.mjs (renderBip), web/bip362.mjs, web/bip362-model.js,
// web/bip362.js and the page module of wasm/pkg-page/. Run after `node wasm/build.mjs`:
//
//   node --test web/bip362.test.mjs
//
//   PASSING  every sample button's script gets the level the BIP's vector requires, from the page
//            module; the table holds the BIP's rows, levels and action keys; the page is built in the
//            sixteen languages with its address, alternates and structured data; an address and a
//            script are read; a history read from a (fake) server that shows a spend gives
//            EXPOSED_AT_REST, and says why;
//   BREAKING  a private key, a recovery phrase (on one line or one word per line), 64 hexadecimal
//            digits, a public key, another network's address and any other text are refused without
//            being classified or repeated; a server that fails gives no facts; a server is asked only
//            past the consent;
//   NEUTRAL   the module of wasm/pkg/, the address check's and the npm package's, is served as its
//            manifest hashes it and is the one the home page pins; the page module is loaded by this
//            page alone; the page carries the site's CSP and loads the site's files only; a server
//            that shows nothing leaves a hash-committed output UNDETERMINED, never
//            EXPOSED_ON_SPEND;
//   INVERSE  the address a script writes is read back as that script, and gets the level
//            classify_address gives it; the article and the home page lead to the page, the page
//            leads back to them, in every language;
//   DERIVED   the sitemap names the page in every language with its date; the vectors are those of the
//            text the module follows; the page module exports what the npm module exports, and
//            classify_script; every text of the page is used; no text of it says a word the kit keeps
//            out.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, posix } from 'node:path';
import { KIT_DIR, SITE, WEB_DIR, bipPath, bipUrl, build, csp, downloadPath, learnPath, pathOf, tree } from './build.mjs';
import { BIP_DATE, BIP_PULL, ROWS, SAMPLES, scriptVectors, tableRows } from './bip362.mjs';
import { HASH_TYPES, classified, coinsOf, factsOf, readInput, typeName, viewOf, whyOf } from './bip362-model.js';
import { esploraFacts } from './esplora-facts.js';
import { FEAR, LANGUAGES, QUANTUM, SAFETY, URGENCY, load, loadLearn } from './i18n/check.mjs';

const PKG = join(KIT_DIR, 'wasm', 'pkg');
const PAGE_PKG = join(KIT_DIR, 'wasm', 'pkg-page');
const npm = await import(join(PKG, 'bmk_wasm.js'));
npm.initSync({ module: readFileSync(join(PKG, 'bmk_wasm_bg.wasm')) });
const glue = await import(join(PAGE_PKG, 'bmk_wasm.js'));
glue.initSync({ module: readFileSync(join(PAGE_PKG, 'bmk_wasm_bg.wasm')) });
const { classify_address, classify_script, parse_addresses } = glue;

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const VECTORS = scriptVectors();
const spkOf = (id) => VECTORS.get(id).script_pubkey;
const EXAMPLE = JSON.parse(readFileSync(join(KIT_DIR, 'examples', 'regtest-facts.json'), 'utf8'));
const SPEND = EXAMPLE.transactions[0]; // spends the P2PKH of key hash 751e..., publishing the key
const P2PKH = 'mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r';
const TIP = { height: 300, hash: '00'.repeat(31) + '2c' };
const BASE = 'https://esplora.test/api';

/** A fake Esplora holding the P2PKH, spent `spends` times. */
function server(spends, failing = false) {
  const spk = SPEND.prevout_scripts[0];
  const routes = {
    'blocks/tip/hash': TIP.hash,
    [`block/${TIP.hash}`]: JSON.stringify({ id: TIP.hash, height: TIP.height }),
    [`block-height/${TIP.height}`]: TIP.hash,
    [`address/${P2PKH}`]: JSON.stringify({ chain_stats: { tx_count: spends * 2, funded_txo_count: spends, spent_txo_count: spends } }),
    [`address/${P2PKH}/utxo`]: '[]',
    [`address/${P2PKH}/txs/chain`]: JSON.stringify([{ txid: SPEND.txid, status: { confirmed: true, block_height: SPEND.height }, vin: [{ prevout: { scriptpubkey: spk } }] }]),
    [`tx/${SPEND.txid}/hex`]: SPEND.hex,
  };
  return async (url) => {
    const body = routes[url.slice(BASE.length + 1)];
    if (failing || body === undefined) return { ok: false, status: failing ? 500 : 404, text: async () => '' };
    return { ok: true, status: 200, text: async () => body };
  };
}

/** What the page reads of the P2PKH from that server. */
async function readHistory(spends, failing = false) {
  const what = readInput(P2PKH, parse_addresses);
  const facts = await esploraFacts({ fetchFn: server(spends, failing), base: BASE, network: 'regtest', entries: [{ address: P2PKH, script_pubkey: what.script }], readAt: '2026-12-14T00:00:00Z' });
  return { what, facts, result: classified(classify_script, what.script, 'regtest', JSON.stringify(facts)) };
}

let SITE_DIR;
let FILES;
test.before(() => {
  SITE_DIR = join(mkdtempSync(join(tmpdir(), 'bmk-bip362-test-')), 'dist');
  build(SITE_DIR);
  FILES = tree(SITE_DIR);
});
test.after(() => rmSync(join(SITE_DIR, '..'), { recursive: true, force: true }));

const html = (path) => FILES.get(path).toString('utf8');
const page = (lang) => html(`${bipPath(lang)}index.html`);
const unescaped = (s) => s.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
const attr = (text, re) => [...text.matchAll(re)].map((m) => unescaped(m[1]));
const pageData = (lang) => JSON.parse(page(lang).match(/<script type="application\/json" id="page-data">(.*?)<\/script>/s)[1]);
/** The file of the site a relative link of `from` leads to. */
const target = (from, href) => posix.join(posix.dirname(from), href.split('#')[0], href.split('#')[0].endsWith('/') ? 'index.html' : '');

test('PASSING: every sample gets the level the BIP\'s vector requires, and the table holds the BIP\'s rows', () => {
  const buttons = [...page('en').matchAll(/<button type="button" class="b362-sample" data-id="([^"]+)" data-script="([0-9a-f]+)" disabled>/g)];
  assert.deepEqual(buttons.map((m) => m[1]), [...VECTORS.keys()], 'one button for each script vector, in the BIP\'s order');
  assert.deepEqual(SAMPLES.map((s) => s.id), [...VECTORS.keys()]);
  for (const [, id, script] of buttons) {
    assert.equal(script, spkOf(id), id);
    const complete = JSON.parse(classify_script(factsOf('bitcoin', 'complete'), script, 'bitcoin'));
    assert.equal(complete.level, VECTORS.get(id).expected, id);
  }
  // The table of BIP 362, "Classification by Output Type", written here from the BIP's text.
  const bip = [
    ['P2PK', 'EXPOSED_AT_REST'], ['multisig', 'EXPOSED_AT_REST'], ['P2PKH', 'EXPOSED_ON_SPEND'], ['P2WPKH', 'EXPOSED_ON_SPEND'],
    ['P2SH', 'EXPOSED_ON_SPEND'], ['P2WSH', 'EXPOSED_ON_SPEND'], ['P2TR', 'EXPOSED_AT_REST'], ['P2MR', 'EXPOSED_ON_SPEND'],
    ['witness', 'UNDETERMINED'], ['nonstandard', 'UNDETERMINED'],
  ];
  const actions = { EXPOSED_AT_REST: 'MIGRATE', EXPOSED_ON_SPEND: 'SWEEP_WHEN_SPENDING', UNDETERMINED: 'MIGRATE' };
  const rows = tableRows(classify_script);
  assert.deepEqual(rows.map((r) => r.level), bip.map(([, level]) => level));
  assert.deepEqual(rows.map((r) => r.action), bip.map(([, level]) => actions[level]));
  rows.forEach((r, i) => assert.ok((r.name ?? r.text).includes(bip[i][0]), `${r.name ?? r.text}: ${bip[i][0]}`));
  const table = page('en').match(/<table class="b362-table">[\s\S]*?<\/table>/)[0];
  assert.deepEqual(attr(table, /<code class="b362-pill [a-z-]+">([A-Z_]+)<\/code>/g), bip.map(([, level]) => level));
});

test('PASSING: the page is built in the sixteen languages, in its language, with its address, alternates and structured data', () => {
  for (const lang of LANGUAGES) {
    const t = load(lang).bip;
    const h = page(lang);
    assert.ok(h.includes(`<html lang="${lang}"`), lang);
    assert.ok(h.includes(`<link rel="canonical" href="${bipUrl(lang)}">`), lang);
    assert.equal(attr(h, /<link rel="alternate" hreflang="[^"]+" href="([^"]+)">/g).length, LANGUAGES.length + 1, lang);
    assert.equal(unescaped(h.match(/<title>(.*?)<\/title>/)[1]), `${t.title} | BTC Migration Kit`, lang);
    assert.ok(h.includes('BIP\u00a0362'), lang);
    const ld = JSON.parse(h.match(/<script type="application\/ld\+json">(.*?)<\/script>/s)[1]);
    const faq = ld.find((x) => x['@type'] === 'FAQPage');
    assert.deepEqual(faq.mainEntity.map((q) => [q.name, q.acceptedAnswer.text]), [1, 2, 3, 4, 5, 6].map((i) => [t[`q${i}`], t[`a${i}`]]), lang);
    assert.equal((h.match(/<details/g) ?? []).length >= 6, true, lang);
    assert.deepEqual(ld.find((x) => x['@type'] === 'BreadcrumbList').itemListElement.at(-1).item, bipUrl(lang), lang);
  }
});

test('PASSING: an address and a script are read; a history that shows a spend gives EXPOSED_AT_REST and says why', async () => {
  const address = readInput(' bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr ', parse_addresses);
  assert.deepEqual([address.network, address.script.slice(0, 4)], ['bitcoin', '5120']);
  assert.equal(readInput('BC1P5CYXNUXMEUWUVKWFEM96LQZSZD02N6XDCJRS20CAC6YQJJWUDPXQKEDRCR', parse_addresses).script, address.script);
  assert.deepEqual(readInput(spkOf('script-04'), parse_addresses), { network: 'bitcoin', script: spkOf('script-04') });
  assert.equal(readInput(P2PKH, parse_addresses).network, 'signet', 'a testnet prefix is read on signet, as the address check reads it');

  const { facts, result, what } = await readHistory(1);
  assert.deepEqual([result.level, result.action, result.byType], ['EXPOSED_AT_REST', 'MIGRATE', 'EXPOSED_ON_SPEND']);
  const en = load('en').bip;
  assert.equal(whyOf(result, true, en), 'Confirmed spends from this script: 1.');
  assert.deepEqual(coinsOf(facts, what.script), { outputs: 0, sats: 0, used: true });
  assert.equal(typeName(result.script_type, en), 'P2PKH');
  assert.deepEqual(['p2ms', 'witness_unknown', 'nonstandard'].map((x) => typeName(x, en)), [en.type_multisig, en.type_witness, en.type_nonstandard]);
  assert.equal(viewOf(result, true).words, 'visible_short');
});

test('BREAKING: secrets, a public key, another network and other texts are refused, never classified nor repeated', () => {
  const wif = 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d';
  const words = `${'abandon '.repeat(11)}about`;
  const hexKey = '1'.repeat(64);
  const xprv = 'xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi';
  for (const secret of [wif, words, words.replace(/ /g, '\n'), words.split(' ').map((w, i) => `${i + 1}. ${w}`).join('\n'), hexKey, `0x${hexKey}`, xprv]) {
    assert.deepEqual(readInput(secret, parse_addresses), { refusal: 'secret' }, secret.slice(0, 12));
    assert.throws(() => classify_script(factsOf('bitcoin'), secret, 'bitcoin'), (e) => !String(e.message).includes(secret.slice(0, 20)) && /input refused/.test(e.message));
  }
  const publicKey = spkOf('script-02').slice(2, -2);
  assert.deepEqual(readInput(publicKey, parse_addresses), { refusal: 'public_key' });
  assert.deepEqual(readInput('0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed', parse_addresses), { refusal: 'other_chain:Ethereum/EVM' });
  for (const text of ['hello', 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyv', 'abc', '', '   ']) assert.deepEqual(readInput(text, parse_addresses), { refusal: 'not_script' }, text);
});

test('BREAKING: a server that fails gives no facts, and no server is asked before the consent', async () => {
  await assert.rejects(readHistory(1, true), /could not be read/);
  const script = readFileSync(join(WEB_DIR, 'bip362.js'), 'utf8');
  const readChain = script.slice(script.indexOf('async function readChain'), script.indexOf('function render()'));
  assert.ok(readChain.indexOf('if (!state.consent)') >= 0 && readChain.indexOf('if (!state.consent)') < readChain.indexOf('esploraFacts('), 'the consent is checked first');
  assert.equal(script.split('esploraFacts(').length - 1, 1, 'the history is read in one place');
  assert.equal((script.match(/\bfetch\b/g) ?? []).length, 2, 'the module\'s bytes, and the reader\'s fetch');
  assert.match(script, /if \(digest !== data\.wasm_sha256\) throw/);
  // A consent ticked over one address is not carried to the next.
  const classify = script.slice(script.indexOf('function classify(text)'), script.indexOf('function refusal(key)'));
  assert.match(classify, /Object\.assign\(state, \{[^}]*consent: false/);
});

test('NEUTRAL: the address check keeps its module; the page module is this page\'s alone; the site\'s CSP and files only', () => {
  const manifest = JSON.parse(readFileSync(join(PKG, 'manifest.json'), 'utf8'));
  for (const name of ['bmk_wasm_bg.wasm', 'bmk_wasm.js']) assert.equal(sha256(FILES.get(`pkg/${name}`)), manifest.artifacts.find((a) => a.file === name).sha256, name);
  assert.deepEqual(manifest.features, ['small-tables']);
  const pageManifest = JSON.parse(readFileSync(join(PAGE_PKG, 'manifest.json'), 'utf8'));
  assert.deepEqual(pageManifest.features, ['small-tables', 'page']);
  for (const name of ['bmk_wasm_bg.wasm', 'bmk_wasm.js']) assert.equal(sha256(FILES.get(`pkg/page/${name}`)), pageManifest.artifacts.find((a) => a.file === name).sha256, name);
  assert.ok(html('index.html').includes(sha256(FILES.get('pkg/bmk_wasm_bg.wasm'))), 'the home page pins the npm module');
  assert.ok(!npm.classify_script, 'the npm module has no export of the page');
  for (const [name, bytes] of FILES) {
    // The manifest names every file of the site, the page module among them.
    if (name === 'bip362.js' || name === 'manifest.json' || name.startsWith('pkg/')) continue;
    assert.ok(!bytes.toString('utf8').includes('pkg/page/'), `${name} loads the page module`);
  }
  for (const lang of LANGUAGES) {
    assert.equal(pageData(lang).wasm_sha256, sha256(FILES.get('pkg/page/bmk_wasm_bg.wasm')), lang);
    assert.ok(page(lang).includes(`content="${csp()}"`), lang);
    for (const m of page(lang).matchAll(/<(?:script|img|link)[^>]*?(?:src|href)="([^"]+)"[^>]*>/g)) {
      if (/rel="(canonical|alternate)"/.test(m[0])) continue;
      assert.ok(FILES.has(posix.join(bipPath(lang), m[1])), `${lang} loads ${m[1]}`);
    }
    assert.ok(!/<[^>]+\sstyle="/.test(page(lang)), `${lang}: the CSP refuses style attributes`);
  }
});

test('NEUTRAL: a history that shows nothing never gives EXPOSED_ON_SPEND', async () => {
  const { result, facts, what } = await readHistory(0);
  assert.equal(facts.history, 'partial');
  assert.deepEqual([result.level, result.byType], ['UNDETERMINED', 'EXPOSED_ON_SPEND']);
  assert.equal(whyOf(result, true, load('en').bip), load('en').bip.why_partial);
  assert.equal(viewOf(result, true).words, 'unknown_short');
  assert.equal(coinsOf(facts, what.script).used, false);
  // Before any reading, a hash-committed output is to be checked on the chain; the other types are final.
  for (const v of VECTORS.values()) {
    const unread = classified(classify_script, v.script_pubkey, 'bitcoin');
    assert.notEqual(unread.level, 'EXPOSED_ON_SPEND', v.id);
    assert.equal(viewOf(unread, false).words === 'chain_short', HASH_TYPES.has(unread.script_type), v.id);
    if (!HASH_TYPES.has(unread.script_type)) assert.equal(unread.level, v.expected, v.id);
  }
});

test('INVERSE: the address a script writes is read back as that script, with the level classify_address gives it', () => {
  let addressed = 0;
  for (const v of VECTORS.values()) {
    const out = JSON.parse(classify_script(factsOf('bitcoin'), v.script_pubkey, 'bitcoin'));
    if (out.address === null) {
      assert.ok(['p2pk', 'p2ms'].includes(out.script_type), v.id);
      continue;
    }
    addressed += 1;
    assert.equal(readInput(out.address, parse_addresses).script, v.script_pubkey, v.id);
    assert.equal(JSON.parse(classify_address(factsOf('bitcoin'), out.address, 'bitcoin')).level, out.level, v.id);
  }
  assert.equal(addressed, 8);
});

test('INVERSE: the home page, every footer and the article lead to the page, and the page leads back, in every language', () => {
  for (const lang of LANGUAGES) {
    const file = `${bipPath(lang)}index.html`;
    const home = `${pathOf(lang)}index.html`;
    const article = `${learnPath(lang, 'bip-362-explained')}index.html`;
    const link = html(home).match(/<a class="how-link" id="bip-362-link" href="([^"]+)">/)[1];
    assert.equal(target(home, link), file, lang);
    for (const from of [home, article, `${downloadPath(lang)}index.html`, file]) {
      const footer = html(from).match(/<footer class="site-foot">[\s\S]*?<\/footer>/)[0];
      // The home page's footer links it by the version it follows; the others by its name.
      const bip = footer.match(/<a class="foot-bip" href="([^"]+)">([\s\S]*?)<\/a>/);
      assert.ok(bip[2].includes('BIP\u00a0362'), from);
      assert.equal(target(from, bip[1]), file, from);
    }
    const prose = html(article).match(/<article class="prose">[\s\S]*?<\/article>/)[0];
    assert.ok(attr(prose, /<a href="([^"]+)"/g).some((h) => target(article, h) === file), article);
    const links = attr(page(lang), /<a [^>]*href="([^"]+)"/g).filter((h) => !h.startsWith('http') && !h.startsWith('#')).map((h) => target(file, h));
    for (const want of [article, `${learnPath(lang, 'check-with-your-own-node')}index.html`, `${downloadPath(lang)}index.html`, home]) assert.ok(links.includes(want), `${lang}: ${want}`);
    // The page leads to the pages on its neighbours, BIP 360 (P2MR) and BIP 361, and to their comparison (14/12).
    for (const slug of ['bip-360-p2mr', 'bip-361-explained', 'bip-360-361-362-compared']) assert.ok(links.includes(`${learnPath(lang, slug)}index.html`), `${lang}: ${slug}`);
    for (const f of links) assert.ok(FILES.has(f), `${lang}: ${f}`);
    assert.ok(page(lang).includes(BIP_PULL), lang);
    assert.equal(target(file, pageData(lang).cli), `${learnPath(lang, 'check-with-your-own-node')}index.html`, lang);
  }
  assert.ok(html('404.html').includes('href="/bip-362/"'));
});

test('DERIVED: the sitemap, the vectors\' source, the two modules\' exports and the texts', () => {
  const xml = html('sitemap.xml');
  for (const lang of LANGUAGES) {
    const url = xml.match(new RegExp(`<url>\\s*<loc>${bipUrl(lang).replace(/[.]/g, '\\.')}</loc>([\\s\\S]*?)</url>`));
    assert.ok(url, lang);
    assert.ok(url[1].includes(`<lastmod>${BIP_DATE}</lastmod>`), lang);
    assert.equal(url[1].match(/hreflang=/g).length, LANGUAGES.length + 1, lang);
  }
  assert.ok(bipUrl('en') === `${SITE}/bip-362/`);
  const vectors = JSON.parse(readFileSync(join(KIT_DIR, 'vectors', 'bip362-0.8.1-text.json'), 'utf8'));
  assert.equal(vectors.source.commit, JSON.parse(glue.kit_info()).bip362_text_commit);
  assert.equal(vectors.bip362_version, JSON.parse(glue.kit_info()).bip362);
  assert.equal(`https://github.com/bitcoin/bips/pull/${vectors.source.pull_request}`, BIP_PULL);
  const exported = (dir) => [...readFileSync(join(dir, 'bmk_wasm.d.ts'), 'utf8').matchAll(/^export function ([a-z_]+)\(/gm)].map((m) => m[1]).sort();
  assert.deepEqual(exported(PAGE_PKG).filter((n) => n !== 'initSync'), [...exported(PKG).filter((n) => n !== 'initSync'), 'classify_script'].sort());

  const sources = ['build.mjs', 'bip362.mjs', 'bip362.js', 'bip362-model.js', 'template.html'].map((f) => readFileSync(join(WEB_DIR, f), 'utf8')).join('\n');
  const used = (key) => new RegExp(`\\.${key}\\b|'${key}'`).test(sources)
    || (/^[qa][1-6]$/.test(key)) || (/^commit_/.test(key) && ROWS.some((r) => r.holds === key)) || (/^type_/.test(key) && ROWS.some((r) => r.text === key));
  for (const key of Object.keys(load('en').bip)) assert.ok(used(key), `the text bip.${key} is used nowhere`);
  for (const lang of LANGUAGES) {
    for (const text of [...Object.values(load(lang).bip), loadLearn(lang)['bip-362-explained'].body.at(-1)]) {
      for (const word of [QUANTUM, ...SAFETY, ...URGENCY, ...FEAR]) assert.ok(!word.test(text), `${lang}: ${text}`);
    }
  }
});
