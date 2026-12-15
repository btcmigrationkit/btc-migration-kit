// The address-check site in a real browser (lots W1 and W3), on this machine only: builds web/dist,
// serves it on 127.0.0.1 (an address it does not hold gets 404.html, as GitHub Pages does), opens it
// in a headless Chrome driven over the DevTools protocol, and checks:
//
//   PASSING  the module loads after its SHA-256 is checked; the three steps run with the example
//            addresses on this computer: the Taproot key is visible, the two others need the chain;
//            in every language the figures come first under the header, the first of them whole on
//            the first screen of a laptop and a phone, and the header's Check brings the address
//            field on screen; in every language the list of articles and three articles open, in
//            their language; an address the site does not hold answers the 404 page, styled, at any
//            depth;
//   BREAKING  a request to an origin the CSP does not list is refused by the browser; an Ethereum
//            address is refused with its network named, a near miss with the plain refusal; a recovery
//            phrase pasted one word per line is named a secret and adds nothing; a phrase of the French
//            list typed on one line is named a secret and not kept in the field;
//   NEUTRAL   the check on this computer sends no request beyond the site's own files; a Bitcoin
//            address typed after them is still read as Bitcoin; an address typed in capitals is the
//            address of the list;
//   INVERSE  a private key typed as an address is refused, and the page does not repeat it; in
//            the sixteen languages the module loads, Arabic and Hebrew run right to left;
//   DERIVED   a new step takes the focus to its heading and brings the wizard on screen; no page
//            is wider than a desktop window or a phone, in any language, with the example
//            addresses in step one, and nothing of a learn page (a code, a command, a list) runs off
//            the screen, and in Hebrew no line ends with a prefix cut from its word (ל-Taproot); on a
//            laptop the footer holds on one row; the open language menu stays inside the screen; the
//            pages write nothing to the console.
//
// The header of every page (Check, Learn, Docs, For custodians, Download) and the figures under it, in
// every language:
//
//   PASSING  on a laptop the five buttons and the language button are on screen, each answering a
//            click at its middle; on a phone they fold into the menu, which the keyboard opens (Enter
//            on its button, then Tab to the first of the five) and closes;
//   BREAKING  on a phone the row of buttons is hidden, nothing of it left to click;
//   NEUTRAL   opening the menu asks for nothing and moves nothing of the page under it;
//   INVERSE  in Arabic and Hebrew the header runs right to left (the mark on the right, the buttons
//            from right to left, the language button on the left; on a phone the menu's button on
//            the left, its icons on the right of their words), in the other languages left to right;
//   DERIVED   at 1280 px the header holds on one line, every item on one axis, none over another or
//            under the corner ribbon; on a phone the mark, the language button and the menu's button
//            hold on one line, clear of the ribbon, and the open menu stays inside the screen.
//
// The download page, in every language:
//
//   PASSING  it opens in its language and direction, its three systems shown, this machine's system
//            first, labelled and its button the main one;
//   BREAKING  a phone's browser gets no system put first: the three cards stay alike;
//   NEUTRAL   it asks for nothing beyond the site's own files;
//   INVERSE  a Windows browser gets the Windows card first, a Linux one the Linux card;
//   DERIVED   nothing of it is wider than a laptop or a phone, no command runs off the screen, the
//            footer holds on one row on a laptop, and the menu's link to it is on screen and free of
//            the corner ribbon on every page, on a laptop and a phone; nothing of the exposure
//            counters runs off the screen on the home page or the download page, in any language.
//
//   CHROME_BIN=/path/to/chrome node web/smoke.mjs
//     SMOKE_SHOTS=dir  also saves pictures: the three steps in English, then each language's first
//                      screen on a desktop and its whole page on a phone; the learn pages (first
//                      screen on a desktop, first screen, first command and whole page on a phone),
//                      the 404 page, the home page's articles and the refusal naming another network;
//                      the download page in English, French and Arabic (first screen and whole page at
//                      1440 px, whole page at 390 px), its systems put first for Windows and a phone,
//                      and the exposure counters of the home page in the same languages (1440 and 390 px)
//     SMOKE_LIVE=1     also checks, against every public server the page offers, the example addresses
//                      and the genesis block's address (which public servers refuse): a result each time
//
// The page for custodians, the line under every footer and the download page's first launch:
//
//   PASSING  in every language the page for custodians opens in its language and direction, its seven
//            pictures load, its button to write is on the first screen and answers a click; a click
//            opens the download page's first launch;
//   BREAKING  the first launch is closed when the download page opens, its steps out of sight;
//   NEUTRAL   the page for custodians asks for nothing beyond the site's own files;
//   INVERSE  the review of BIP 362 reads left to right, in English, in a page of either direction;
//   DERIVED   nothing of the page is wider than a laptop or a phone, its footer holds on one row on a
//            laptop; on every kind of page the line under the footer sits below the row, inside the
//            screen, links the team's site, and runs right to left in Arabic and Hebrew only; the first
//            launch, open, fits a laptop and a phone.
//     SMOKE_SHOTS=dir  also: the page for custodians in English (first screen and whole page, 1440 and
//                      390 px), the home page with its line to it, the footer in English and Arabic,
//                      the download page's check in English, its first launch closed and open
//
// The page on BIP 362, in every language:
//
//   PASSING  it opens in its language and direction, its module loaded and checked; a sample of the
//            BIP gives its level, a hash-committed one offers to read its history;
//   BREAKING  a private key is refused, not kept in the field nor repeated; without the consent no
//            server is asked, and the box is named;
//   INVERSE  a consent ticked over one address is asked again for the next;
//   NEUTRAL   classifying asks for nothing beyond the site's own files;
//   DERIVED   nothing of the page is wider than a laptop or a phone, with a result shown, and on a
//            laptop its footer holds on one row.
//     SMOKE_SHOTS=dir  also: the page in English, French and Arabic, at 1280 and 390 px
//
// Not part of scripts/ci.sh: it needs a browser. Exit 0 when every check passes.

import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, normalize } from 'node:path';
import { REPO, build, custodyPath, downloadPath, learnPath } from './build.mjs';
import { AUTHORS } from './authors.mjs';
import { MAILTO } from './custody.mjs';
import { LANGUAGES, RTL, load, loadLearn } from './i18n/check.mjs';
import { ARTICLES, plainOf } from './learn.mjs';
import { fill, isolate } from './model.js';

const CHROME = process.env.CHROME_BIN;
if (!CHROME || !existsSync(CHROME)) {
  console.error('web smoke: set CHROME_BIN to a Chrome or Chromium binary');
  process.exit(2);
}
const WIF = 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d';
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.json': 'application/json', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.xml': 'application/xml', '.txt': 'text/plain', '.png': 'image/png', '.webp': 'image/webp' };

const work = mkdtempSync(join(tmpdir(), 'bmk-web-smoke-'));
const dist = join(work, 'dist');
build(dist);
const served = [];
const server = createServer((req, res) => {
  let path = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)).replace(/^\/+/, '');
  if (path === '' || path.endsWith('/')) path += 'index.html';
  served.push(path);
  const file = join(dist, path);
  if (!file.startsWith(dist) || !existsSync(file)) {
    // As GitHub Pages does: the site's own 404 page, at any depth.
    res.writeHead(404, { 'content-type': 'text/html' }).end(readFileSync(join(dist, '404.html')));
    return;
  }
  res.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream' }).end(readFileSync(file));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const origin = `http://127.0.0.1:${server.address().port}`;

// --use-mock-keychain and --password-store=basic: a fresh profile never asks the system keychain.
const profile = join(work, 'profile');
const chrome = spawn(
  CHROME,
  ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--use-mock-keychain',
    '--password-store=basic', `--user-data-dir=${profile}`, '--remote-debugging-port=0', 'about:blank'],
  { stdio: ['ignore', 'ignore', 'ignore'] },
);
const stopChrome = () => {
  try {
    chrome.kill('SIGKILL');
  } catch {
    /* already gone */
  }
  // Its helpers carry the profile path: only ours are matched.
  spawnSync('pkill', ['-9', '-f', profile]);
};
let port = 0;
for (const deadline = Date.now() + 60_000; !port; await new Promise((r) => setTimeout(r, 200))) {
  if (Date.now() > deadline) {
    stopChrome();
    console.error('web smoke: Chrome wrote no DevToolsActivePort in 60 s');
    process.exit(1);
  }
  const portFile = join(profile, 'DevToolsActivePort');
  if (existsSync(portFile)) port = Number(readFileSync(portFile, 'utf8').split('\n')[0]) || 0;
}
const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r));
let id = 0;
const pending = new Map();
const events = [];
ws.addEventListener('message', (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) {
    pending.get(msg.id)(msg);
    pending.delete(msg.id);
  } else if (msg.method) events.push(msg);
});
const send = (method, params = {}) =>
  new Promise((resolve) => {
    id += 1;
    pending.set(id, resolve);
    ws.send(JSON.stringify({ id, method, params }));
  });
const evaluate = async (expression) => (await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })).result?.result?.value;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitFor = async (expression, ms = 15_000) => {
  for (let t = 0; t < ms; t += 100) {
    if (await evaluate(expression)) return true;
    await sleep(100);
  }
  return false;
};

const results = [];
const check = (label, ok, detail = '') => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'} ${label}${detail ? `: ${detail}` : ''}`);
};

await send('Network.enable');
await send('Runtime.enable');
// The visitor's browser speaks the language of the page it opens, so that the offer of another
// language (lang-offer.js, held by web/lang-offer.test.mjs) does not lie over the header this smoke test
// measures: the offer is fixed at the top of a phone's screen, over the mark and the language button.
await send('Page.enable');
await send('Page.addScriptToEvaluateOnNewDocument', { source: "Object.defineProperty(Navigator.prototype, 'languages', { get: () => [document.documentElement.lang] }); Object.defineProperty(Navigator.prototype, 'language', { get: () => document.documentElement.lang });" });
const t = JSON.parse(readFileSync(join(dist, 'index.html'), 'utf8').match(/id="page-data">(.*?)<\/script>/s)[1]);
const shots = process.env.SMOKE_SHOTS;
// Widths are measured against the html element's clientWidth: on a phone the window's innerWidth
// grows with a page wider than the screen, and would hide it (the home page was 685 px wide on a
// 390 px phone, from the glow behind its title, and the check passed).
const viewport = async (width) => {
  await send('Emulation.setDeviceMetricsOverride', { width, height: width < 600 ? 844 : 1000, deviceScaleFactor: 1, mobile: width < 600 });
  await sleep(250);
};
const shoot = async (name, width = 1280, full = true) => {
  if (!shots) return;
  await viewport(width);
  const shot = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full });
  (await import('node:fs')).writeFileSync(join(shots, `${name}.png`), Buffer.from(shot.result.data, 'base64'));
};
// Opens a page and waits for its module: true once it is loaded and checked, false if it failed.
const open = async (path) => {
  await send('Page.navigate', { url: `${origin}/${path}` });
  await waitFor(`(document.getElementById('integrity')?.dataset.state ?? 'loading') !== 'loading'`, 20_000);
  return (await evaluate(`document.getElementById('integrity').dataset.state`)) === 'ready';
};
// Fills step one with the example addresses, in the page's own language.
const example = () => evaluate(`(() => { const label = JSON.parse(document.getElementById('page-data').textContent).wizard.example;
  const el = [...document.querySelectorAll('#wizard-body button')].find((b) => b.textContent.includes(label)); if (!el) return false; el.click(); return true; })()`);
const click = (selector) => evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.click(); return true; })()`);
// On a laptop the footer holds on one row: an item below or above the logo's row is named.
const FOOT_ROW = `(() => { const items = [...document.querySelectorAll('.site-foot .wrap > *')]; const a = items[0].getBoundingClientRect();
  const off = items.find((el) => { const r = el.getBoundingClientRect(); return r.top >= a.bottom || r.bottom <= a.top; }); return off ? (off.className || off.tagName) + ' on another row' : ''; })()`;
const footWrapped = [];
const clickText = (text) => evaluate(`(() => { const el = [...document.querySelectorAll('#wizard-body button')].find((b) => b.textContent.includes(${JSON.stringify(text)})); if (!el) return false; el.click(); return true; })()`);

await open('index.html');
const integrity = await evaluate(`[document.getElementById('integrity').className, document.getElementById('integrity').textContent]`);
check(`PASSING: the module loads in ${version.Browser} after its SHA-256 is checked`, integrity[0] === 'integrity' && integrity[1].includes('SHA-256'), integrity[1]);
await shoot('en-step1');

const before = events.filter((e) => e.method === 'Network.requestWillBeSent').length;
await clickText(t.wizard.example);
await clickText(t.wizard.continue);
await waitFor(`document.querySelector('.choices') !== null`);
await shoot('en-step2');
const focused = await evaluate(`document.activeElement?.id ?? ''`);
await evaluate(`window.scrollTo({ top: document.body.scrollHeight, behavior: 'instant' })`);
await clickText(t.dyn.check_other.replace('{n}', '3'));
await waitFor(`document.querySelector('.summary') !== null`);
const back = await waitFor(`(() => { const top = document.querySelector('.wizard').getBoundingClientRect().top; return top >= 0 && top < window.innerHeight; })()`);
check('DERIVED: a new step takes the focus to its heading and brings the wizard back on screen', focused === 'wizard-title' && back, JSON.stringify([focused, back]));
const summary = await evaluate(`[document.querySelector('.summary-txt h2').textContent, [...document.querySelectorAll('.group h3')].map((h) => h.textContent)]`);
check('PASSING: the three steps run on this computer with the example addresses', summary[0] === t.dyn.summary_offline.replace('{visible}', '1').replace('{n}', '3')
  && summary[1].join('|') === `${t.levels.visible_short}1|${t.levels.chain_short}2`, JSON.stringify(summary));
const after = events.filter((e) => e.method === 'Network.requestWillBeSent').slice(before);
check('NEUTRAL: the check on this computer sends no request', after.length === 0, after.map((e) => e.params.request.url).join(' '));
await shoot('en-step3');
await shoot('en-step3-phone', 390);
await viewport(1280);
// A key already visible: the results lead to the migration section.
await click('.group.lv-visible .how-link');
const moved = await waitFor(`(() => { const r = document.getElementById('move').getBoundingClientRect(); return r.top >= 0 && r.top < window.innerHeight / 2; })()`);
check('PASSING: from a key already visible, the results lead to how to move the coins', moved);
await evaluate(`document.querySelector('.wizard').scrollIntoView({ block: 'start', behavior: 'instant' })`);
// Addresses left to the chain: checking them on a server is the main action, the list kept, and
// starting again stays visible beside it.
const offlineFoot = await evaluate(`[document.getElementById('on-server')?.classList.contains('btn-primary') === true, document.getElementById('restart')?.classList.contains('btn-secondary') === true]`);
await click('#on-server');
const onServer = await waitFor(`document.querySelector('.choice.on')?.textContent.includes(${JSON.stringify(t.wizard.server_title)}) && document.getElementById('check-btn')?.textContent.includes(${JSON.stringify(t.dyn.check_other.replace('{n}', '3'))})`);
check('PASSING: after the offline check, the addresses left to the chain go to a server in one click, the list kept', offlineFoot.every(Boolean) && onServer, JSON.stringify([offlineFoot, onServer]));
// Step two with the server picker open fits a phone: nothing wider than the screen, nothing cut.
await viewport(390);
const fits = await evaluate(`(() => { const b = document.querySelector('.server-box'); return document.documentElement.scrollWidth <= document.documentElement.clientWidth && b.scrollWidth <= b.clientWidth
  && [...document.querySelectorAll('.srv')].every((x) => x.getBoundingClientRect().right <= b.getBoundingClientRect().right + 0.5)
  && [...document.querySelectorAll('.srv-name')].every((x) => x.scrollWidth <= x.clientWidth); })()`);
check('DERIVED: step two with the server picker fits a phone, nothing wider than the screen or cut, every server\'s name whole', fits);
await viewport(1280);
// Without the consent, Check says what is missing and asks nothing.
const beforeConsent = events.filter((e) => e.method === 'Network.requestWillBeSent').length;
await click('#check-btn');
const hint = await waitFor(`document.getElementById('consent-hint')?.textContent === ${JSON.stringify(t.wizard.consent_needed)} && document.activeElement?.closest('.consent') !== null`);
const askedNothing = events.filter((e) => e.method === 'Network.requestWillBeSent').length === beforeConsent;
check('BREAKING: Check without the consent names the missing box, gives it the focus and sends nothing', hint && askedNothing, JSON.stringify([hint, askedNothing]));
// Starting again brings back an empty first step.
await clickText(t.wizard.offline_title);
await clickText(t.dyn.check_other.replace('{n}', '3'));
await waitFor(`document.getElementById('restart') !== null`);
await click('#restart');
const again = await waitFor(`document.querySelector('.field') !== null && document.querySelectorAll('#wizard-body .card').length === 0 && document.activeElement?.id === 'wizard-title'`);
check('INVERSE: from the results, starting again brings back an empty first step', again);

if (process.env.SMOKE_LIVE) {
  // Every public server the page offers, from this browser (its real CORS): the three example
  // addresses, and the genesis block's address, which public servers refuse to list.
  const GENESIS = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa';
  const bases = t.servers.bitcoin.map((x) => x.base);
  const bad = [];
  const firstLive = events.filter((e) => e.method === 'Network.requestWillBeSent').length;
  for (const base of bases) {
    await open('index.html');
    await example();
    await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ${JSON.stringify(GENESIS)}; i.dispatchEvent(new Event('input')); return true; })()`);
    await clickText(t.wizard.add);
    await clickText(t.wizard.continue);
    await clickText(t.wizard.server_title);
    await evaluate(`(() => { document.querySelector('.srv[data-base="${base}"]').click(); document.querySelector('.consent input').click(); return true; })()`);
    if (base === bases[1]) await shoot('en-step2-server');
    await clickText(t.dyn.check_other.replace('{n}', '4'));
    await waitFor(`document.querySelector('.summary') !== null || document.querySelector('.refusal') !== null`, 60_000);
    const got = await evaluate(`[document.querySelector('.refusal')?.textContent ?? null, document.querySelectorAll('.group.lv-visible .card').length,
      [...document.querySelectorAll('.card')].find((c) => c.querySelector('.mono')?.title === ${JSON.stringify(GENESIS)})?.textContent ?? '']`);
    const taproot = await evaluate(`[...document.querySelectorAll('.card')].find((c) => c.querySelector('.mono')?.title.startsWith('bc1p'))?.textContent ?? ''`);
    if (got[0] !== null || got[1] < 3) bad.push(`${base}: ${got[0] ?? `${got[1]} visible`}`);
    else if (!taproot.includes(t.dyn.empty_visible)) bad.push(`${base}: the empty Taproot example does not say not to receive on it again`);
    else if (await evaluate(`document.querySelector('.group.lv-visible .group-head p') !== null`)) bad.push(`${base}: "move these coins" said over empty addresses`);
    else console.log(`     ${base}: 3 keys visible; genesis address ${got[2].includes(t.dyn.refused) ? 'left out by the server, shown from the address alone' : 'read'}`);
  }
  check('PASSING (live): every public server offered reads the examples in this browser, the genesis address shown from the address alone when refused', bad.length === 0, bad.join(' | '));
  const asked = events.filter((e) => e.method === 'Network.requestWillBeSent').slice(firstLive).map((e) => new URL(e.params.request.url).origin);
  const allowed = new Set([origin, ...bases.map((b) => new URL(b).origin)]);
  check('NEUTRAL (live): only the site and the servers offered were asked', asked.every((o) => allowed.has(o)), [...new Set(asked)].join(' '));
  await shoot('en-live');
}

// Console output of the pages' own work, taken before the probe below (whose refusal the browser logs).
const consoleCalls = events.filter((e) => e.method === 'Runtime.consoleAPICalled' || e.method === 'Runtime.exceptionThrown');
const refused = await evaluate(`fetch('https://example.org/').then(() => 'answered', (e) => 'refused')`);
check('BREAKING: a request to an origin the CSP does not list is refused', refused === 'refused');

await open('index.html');
await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ${JSON.stringify(WIF)}; i.dispatchEvent(new Event('input')); return true; })()`);
await clickText(t.wizard.add);
await sleep(200);
const text = await evaluate(`document.body.innerText`);
const refusal = await evaluate(`document.querySelector('.refusal')?.textContent ?? ''`);
const kept = await evaluate(`document.querySelector('.field input').value`);
check('INVERSE: a private key is refused, not repeated, and not kept in the field', !text.includes(WIF) && refusal === t.dyn.secret && kept === '', refusal);
// A mistyped address, then Enter: refused, and left in the field to be corrected.
const TYPO = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyX';
await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ${JSON.stringify(TYPO)}; i.dispatchEvent(new Event('input')); i.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); return true; })()`);
await sleep(200);
const typo = await evaluate(`[document.querySelector('.field input').value, [...document.querySelectorAll('.refusal')].map((r) => r.textContent)]`);
check('BREAKING: a mistyped address is refused and stays in the field to be corrected', typo[0] === TYPO && typo[1].join('|') === t.dyn.not_address, JSON.stringify(typo));
// A list pasted with three faults says each of them, and adds the rest.
await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ''; const d = new DataTransfer();
  d.setData('text', ['bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr', 'not-an-address', 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', 'tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl'].join('\\n'));
  i.dispatchEvent(new ClipboardEvent('paste', { clipboardData: d, bubbles: true, cancelable: true })); return true; })()`);
await sleep(200);
const pasted = await evaluate(`[document.querySelectorAll('#wizard-body .card').length, [...document.querySelectorAll('.refusal')].map((r) => r.textContent).sort()]`);
check('DERIVED: a pasted list with three faults says each of them and adds the two good addresses', pasted[0] === 2 && pasted[1].join('|') === [t.dyn.not_address, t.dyn.other_network, t.dyn.duplicate].sort().join('|'), JSON.stringify(pasted));
// A recovery phrase pasted one word per line, numbered, as it is most often written: named a secret,
// once, none of its lines added, nothing of it left on the page.
const PHRASE_LINES = ['abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'abandon', 'about'].map((w, i) => `${i + 1}. ${w}`).join('\n');
await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ''; const d = new DataTransfer();
  d.setData('text', ${JSON.stringify(PHRASE_LINES)});
  i.dispatchEvent(new ClipboardEvent('paste', { clipboardData: d, bubbles: true, cancelable: true })); return true; })()`);
await sleep(200);
const phrase = await evaluate(`[document.querySelectorAll('#wizard-body .card').length, [...document.querySelectorAll('.refusal')].map((r) => r.textContent), document.querySelector('.field input').value, document.body.innerText.includes('abandon')]`);
check('BREAKING: a recovery phrase pasted one word per line is named a secret, once, adds no line and leaves nothing of itself on the page', phrase[0] === 2 && phrase[1].join('|') === t.dyn.secret && phrase[2] === '' && phrase[3] === false, JSON.stringify(phrase));
// A phrase of the French list typed on one line, then Enter (audit 3, n° 5): named a secret, not
// kept in the field, nothing of it on the page.
const FRENCH = JSON.parse(readFileSync(new URL('../crates/bmk-inputs/tests/audit3_secrets/phrases.json', import.meta.url), 'utf8')).french.nfc[0];
await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ${JSON.stringify(FRENCH)}; i.dispatchEvent(new Event('input')); i.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); return true; })()`);
await sleep(200);
const french = await evaluate(`[[...document.querySelectorAll('.refusal')].map((r) => r.textContent), document.querySelector('.field input').value, document.body.innerText.includes(${JSON.stringify(FRENCH.split(' ')[1])})]`);
check('BREAKING: a phrase of the French list typed on one line is named a secret, not kept in the field, not shown', french[0].join('|') === t.dyn.secret && french[1] === '' && french[2] === false, JSON.stringify(french));
// The same address in capitals (the form of a QR code, BIP 173), then Enter: read as the address the list holds.
await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = 'BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU'; i.dispatchEvent(new Event('input')); i.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); return true; })()`);
await sleep(200);
const capitals = await evaluate(`[document.querySelectorAll('#wizard-body .card').length, [...document.querySelectorAll('.refusal')].map((r) => r.textContent)]`);
check('NEUTRAL: an address of the list typed in capitals is the same address: named a duplicate, nothing added', capitals[0] === 2 && capitals[1].join('|') === t.dyn.duplicate, JSON.stringify(capitals));

// Every language: its module loads, it runs in its direction, and with the example addresses in
// step one it is no wider than a desktop window or a phone.
const wide = [];
const wrongDir = [];
const low = [];
const toCheck = [];
const ribbon = [];
for (const lang of LANGUAGES) {
  await viewport(1280);
  const ok = await open(lang === 'en' ? 'index.html' : `${lang}/index.html`);
  if (!ok) wrongDir.push(`${lang}: module`);
  if ((await evaluate(`document.documentElement.dir`)) !== (RTL.has(lang) ? 'rtl' : 'ltr')) wrongDir.push(lang);
  // The figures come first under the header, the first of them (its name, its bitcoins, its share)
  // whole on the first screen of a laptop and of a phone; the header's Check, in its row on a laptop
  // and in the menu on a phone, brings the address field on screen.
  for (const [width, height] of [[1280, 800], [390, 844]]) {
    await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
    await sleep(200);
    // The home page opens with the band of the first counter since 2026-12-15, as every other page:
    // its hero and the presentation video fit the first screen.
    const first = await evaluate(`(() => { window.scrollTo(0, 0); const main = document.querySelector('main');
      if (!main.firstElementChild?.classList.contains('census-band')) return 'the main content opens with ' + (main.firstElementChild?.className || 'nothing');
      const header = document.querySelector('header.top').getBoundingClientRect();
      const t = main.firstElementChild; const parts = [t.querySelector('.band-btc'), t.querySelector('.band-share'), t.querySelector('.band-label')].map((e) => e.getBoundingClientRect());
      if (parts.some((r) => r.top < header.bottom || r.bottom > ${height})) return 'the first figure runs from ' + Math.round(Math.min(...parts.map((r) => r.top))) + ' to ' + Math.round(Math.max(...parts.map((r) => r.bottom)));
      return ''; })()`);
    if (first) low.push(`${lang}@${width}x${height}: ${first}`);
    if (width < 600) await evaluate(`document.querySelector('.nav-menu').open = true`);
    await click(width < 600 ? '.menu-panel .nav-check' : '.top-nav .nav-check');
    const reached = await waitFor(`(() => { const r = document.querySelector('.field').getBoundingClientRect(); return r.top >= 0 && r.bottom <= window.innerHeight && location.hash === '#check'; })()`, 5000);
    if (!reached) toCheck.push(`${lang}@${width}x${height}: ${await evaluate(`(() => { const r = document.querySelector('.field').getBoundingClientRect(); return 'the field at ' + Math.round(r.top) + ' to ' + Math.round(r.bottom) + ', scrolled ' + Math.round(scrollY) + ', ' + (location.hash || 'no hash'); })()`)}`);
    await evaluate(`(() => { const d = document.querySelector('.nav-menu'); d.open = false; history.replaceState(null, '', location.pathname); window.scrollTo(0, 0); return true; })()`);
  }
  await viewport(1280);
  await example();
  await sleep(150);
  for (const width of [1280, 390]) {
    await viewport(width);
    if (!(await evaluate(`document.documentElement.scrollWidth <= document.documentElement.clientWidth`))) wide.push(`${lang}@${width}`);
    const foot = width === 1280 ? await evaluate(FOOT_ROW) : '';
    if (foot) footWrapped.push(`${lang} home: ${foot}`);
    // The header holds on one line: the language button is no taller than the logo's row.
    if (!(await evaluate(`document.querySelector('.langs summary').getBoundingClientRect().height <= 40`))) wide.push(`${lang}@${width}: language button`);
    // The corner ribbon covers no point of the language button, its band answers a click with the
    // repository, and it sits in the corner on the button's side (left in Arabic and Hebrew).
    const corner = await evaluate(`(() => {
      window.scrollTo(0, 0);
      const s = document.querySelector('.langs summary').getBoundingClientRect();
      const points = [[s.left + 2, s.top + 2], [s.right - 2, s.top + 2], [s.left + 2, s.bottom - 2], [s.right - 2, s.bottom - 2], [(s.left + s.right) / 2, (s.top + s.bottom) / 2]];
      const free = points.every(([x, y]) => document.querySelector('.langs').contains(document.elementFromPoint(x, y)));
      const b = document.querySelector('.gh-ribbon span').getBoundingClientRect();
      const hit = document.elementFromPoint((b.left + b.right) / 2, (b.top + b.bottom) / 2);
      const link = hit && hit.closest('.gh-ribbon');
      const left = (b.left + b.right) / 2 < document.documentElement.clientWidth / 2;
      return [free, !!link && link.href === ${JSON.stringify(REPO)}, left === (document.documentElement.dir === 'rtl')];
    })()`);
    if (!corner.every(Boolean)) ribbon.push(`${lang}@${width}: ${JSON.stringify(corner)}`);
  }
  await shoot(lang, 1280, false);
  await shoot(`${lang}-phone`, 390);
}
check('INVERSE: in the sixteen languages the module loads, Arabic and Hebrew right to left, the others left to right', wrongDir.length === 0, wrongDir.join(' '));
check('DERIVED: no page is wider than a desktop window or a phone, and its header holds on one line, in any language', wide.length === 0, wide.join(' '));
check('PASSING: in every language the figures come first under the header, the first of them whole on the first screen of a laptop (1280 by 800) and of a phone', low.length === 0, low.join(' '));
check('PASSING: in every language the header\'s Check, in its row on a laptop and in the menu on a phone, brings the address field on screen', toCheck.length === 0, toCheck.join(' '));
check('DERIVED: in every language, on a laptop and a phone, the GitHub ribbon covers nothing of the language button, opens the repository, and sits on the button\'s side', ribbon.length === 0, ribbon.join(' '));

// The presentation video in the hero (web/video.js, 2026-12-15), in every language, at the screens the
// owner named: a laptop of 1280 by 720, 1366 by 768 and 1440 by 900, and a phone of 390 by 844.
//
//   PASSING   its picture and its words are whole on the first screen, under the header, nothing
//             scrolled;
//   BREAKING  with the offer of another language shown (lang-offer.js, drawn as it draws it), the
//             offer covers nothing of it, and it is still whole on the first screen;
//   NEUTRAL   its picture keeps a 16:9 box whether the picture has loaded or not: nothing moves when
//             it arrives; no frame and no request to YouTube before a click;
//   INVERSE   on a laptop the video sits on the end side of the text (right, or left in Arabic and
//             Hebrew), beside the title; on a phone it comes after the title and before the paragraph;
//   DERIVED   the address field follows close: whole on the first screen of 1440 by 900, its top on
//             the first screen of 1366 by 768, within 40 px of the first screen of 1280 by 720.
const VIDEO_SCREENS = [[1280, 720], [1366, 768], [1440, 900], [390, 844]];
const videoLow = [];
const videoCovered = [];
const videoShift = [];
const videoSide = [];
const videoField = [];
const MEASURE_VIDEO = `(() => {
  window.scrollTo(0, 0);
  const box = (s) => { const e = document.querySelector(s); if (!e) return null; const r = e.getBoundingClientRect(); return { top: r.top, bottom: r.bottom, left: r.left, right: r.right, width: r.width, height: r.height }; };
  return { card: box('.video-open'), thumb: box('.video-thumb'), h1: box('.hero h1'), sub: box('.hero .sub'), header: box('header.top'), offer: box('.lang-offer'), field: box('.field'),
    width: document.documentElement.clientWidth, height: window.innerHeight, rtl: document.documentElement.dir === 'rtl', frames: document.querySelectorAll('iframe').length,
    youtube: performance.getEntriesByType('resource').filter((e) => /youtube|ytimg|googlevideo/.test(e.name)).length };
})()`;
for (const lang of LANGUAGES) {
  for (const [width, height] of VIDEO_SCREENS) {
    await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
    await open(lang === 'en' ? 'index.html' : `${lang}/index.html`);
    await sleep(150);
    const at = `${lang}@${width}x${height}`;
    const m = await evaluate(MEASURE_VIDEO);
    if (!m.card || m.card.top < m.header.bottom || m.card.bottom > m.height) videoLow.push(`${at}: ${m.card ? `${Math.round(m.card.top)} to ${Math.round(m.card.bottom)}` : 'no video'}`);
    if (m.thumb && Math.abs(m.thumb.width * 9 / 16 - m.thumb.height) > 1.5) videoShift.push(`${at}: ${Math.round(m.thumb.width)} by ${Math.round(m.thumb.height)}`);
    if (m.frames || m.youtube) videoShift.push(`${at}: ${m.frames} frame(s), ${m.youtube} request(s) to YouTube before a click`);
    if (width >= 1024) {
      const end = m.rtl ? m.thumb.right < m.width / 2 : m.thumb.left > m.width / 2;
      const beside = m.thumb.top < m.h1.bottom && m.thumb.bottom > m.h1.top;
      if (!end || !beside) videoSide.push(`${at}: the video is not beside the title on the end side`);
      if (m.field.top > (width === 1280 ? m.height + 40 : m.height) || (width === 1440 && m.field.bottom > m.height)) videoField.push(`${at}: the field at ${Math.round(m.field.top)} to ${Math.round(m.field.bottom)}`);
    } else if (!(m.h1.bottom <= m.card.top && m.card.bottom <= m.sub.top)) videoSide.push(`${at}: the video is not between the title and the paragraph`);
    // The same picture box before its picture: the image hidden, the box the same.
    const unloaded = await evaluate(`(() => { const i = document.querySelector('.video-thumb img'); const before = document.querySelector('.video-open').getBoundingClientRect().height; i.style.display = 'none'; const after = document.querySelector('.video-open').getBoundingClientRect().height; i.style.display = ''; return Math.abs(before - after); })()`);
    if (unloaded > 0.5) videoShift.push(`${at}: the video's box moves by ${unloaded} px without its picture`);
    // The offer of another language, drawn as lang-offer.js draws it.
    const other = lang === 'en' ? 'fr' : 'en';
    await evaluate(`import(location.origin + '/lang-offer.js').then((m) => { m.drawOffer(document, '${other}', '#'); return true; })`);
    await sleep(100);
    const o = await evaluate(MEASURE_VIDEO);
    const overlap = o.offer && !(o.offer.bottom <= o.card.top || o.offer.top >= o.card.bottom || o.offer.right <= o.card.left || o.offer.left >= o.card.right);
    if (!o.offer || overlap || o.card.bottom > o.height) videoCovered.push(`${at}: ${o.offer ? `offer ${Math.round(o.offer.top)} to ${Math.round(o.offer.bottom)}, video ${Math.round(o.card.top)} to ${Math.round(o.card.bottom)}` : 'no offer drawn'}`);
  }
}
await viewport(1280);
check('PASSING: in every language the presentation video, its picture and its words, is whole on the first screen of 1280 by 720, 1366 by 768, 1440 by 900 and of a phone of 390 by 844, nothing scrolled', videoLow.length === 0, videoLow.join(' '));
check('BREAKING: with the offer of another language shown, the offer covers nothing of the video, still whole on the first screen, in every language and on every screen', videoCovered.length === 0, videoCovered.join(' '));
check('NEUTRAL: the video\'s picture keeps its 16:9 box with or without its picture, and the page holds no frame and asks YouTube nothing before a click', videoShift.length === 0, videoShift.join(' '));
check('INVERSE: on a laptop the video sits beside the title on the end side, left in Arabic and Hebrew, right in the others; on a phone it comes between the title and the paragraph', videoSide.length === 0, videoSide.join(' '));
check('DERIVED: the address field follows the hero close: whole on the first screen of 1440 by 900, its top on that of 1366 by 768, within 40 px of that of 1280 by 720', videoField.length === 0, videoField.join(' '));

// Addresses of other networks (lot W3), in every language: an Ethereum address is refused with its
// network named, beside the field and once added; a near miss (a wrong EIP-55 checksum) keeps the
// plain refusal; a Bitcoin address typed after them is read as before.
const EVM = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed';
const EVM_TYPO = '0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAeD';
const otherWrong = [];
const typeIn = (text, enter = false) => evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ${JSON.stringify(text)}; i.dispatchEvent(new Event('input'));
  ${enter ? "i.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));" : ''} return true; })()`);
for (const lang of LANGUAGES) {
  const dyn = load(lang).dyn;
  await viewport(1280);
  await open(lang === 'en' ? 'index.html' : `${lang}/index.html`);
  await typeIn(EVM);
  await sleep(100);
  const badge = await evaluate(`document.querySelector('.detect')?.textContent ?? ''`);
  await typeIn(EVM, true);
  await sleep(150);
  const refusals = await evaluate(`[...document.querySelectorAll('.refusal')].map((r) => r.textContent)`);
  const kept = await evaluate(`document.querySelector('.field input').value`);
  if (shots && (lang === 'en' || lang === 'ar')) {
    await evaluate(`document.querySelector('.wizard').scrollIntoView({ block: 'start', behavior: 'instant' })`);
    await shoot(`other-chain-${lang}`, 1280, false);
    await shoot(`other-chain-${lang}-phone`, 390, false);
    await viewport(1280);
  }
  await typeIn(EVM_TYPO);
  await sleep(100);
  const typoBadge = await evaluate(`document.querySelector('.detect')?.textContent ?? ''`);
  await typeIn('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu');
  await sleep(100);
  const btcBadge = await evaluate(`document.querySelector('.detect')?.textContent ?? ''`);
  const want = [fill(dyn.other_chain_short, { chain: isolate('Ethereum/EVM') }), fill(dyn.other_chain, { chain: isolate('Ethereum/EVM') }), EVM, dyn.not_address, dyn.type_p2wpkh];
  const got = [badge, refusals.join('|'), kept, typoBadge, btcBadge];
  if (got.some((g, i) => g !== want[i])) otherWrong.push(`${lang}: ${JSON.stringify(got)}`);
}
check('BREAKING: in every language an Ethereum address is refused with its network named, a near miss with the plain refusal, and a Bitcoin address is still read', otherWrong.length === 0, otherWrong.join(' '));

// The header of every page, in every language (see the families at the top): the home page, the
// download page, the page for custodians, the list of articles and an article, on a laptop (1280 px, and
// 1180 px, the narrowest width that keeps the row) and on a phone (390 px, and 320 px).
const HEADER_ROW = `(() => {
  window.scrollTo(0, 0);
  const wrap = document.querySelector('.top .wrap'); const w = document.documentElement.clientWidth;
  const items = [...wrap.children].filter((e) => getComputedStyle(e).display !== 'none');
  const boxes = items.flatMap((e) => (e.classList.contains('top-nav') ? [...e.children] : e.matches('details') ? [e.querySelector('summary')] : [e]));
  const r = boxes.map((b) => b.getBoundingClientRect());
  const name = (b) => (b.className || b.parentElement.className || b.tagName).toString();
  const mids = r.map((x) => (x.top + x.bottom) / 2);
  if (Math.max(...mids) - Math.min(...mids) > 2) return 'not on one line: ' + mids.map(Math.round).join(',');
  for (let i = 0; i < r.length; i++) for (let j = i + 1; j < r.length; j++) if (r[i].left < r[j].right - 0.5 && r[j].left < r[i].right - 0.5) return name(boxes[i]) + ' over ' + name(boxes[j]);
  if (r.some((x) => x.width === 0 || x.left < 0 || x.right > w)) return 'off screen';
  // Each answers a click at its middle and at the middle of each edge; at its corners, rounded, nothing
  // of the corner ribbon lies over it.
  for (const [i, b] of boxes.entries()) {
    const x = r[i]; const cx = (x.left + x.right) / 2; const cy = (x.top + x.bottom) / 2;
    for (const [px, py] of [[cx, cy], [cx, x.top + 3], [cx, x.bottom - 3], [x.left + 3, cy], [x.right - 3, cy]]) {
      const hit = document.elementFromPoint(px, py);
      if (!hit || !b.contains(hit)) return name(b) + ' covered by ' + (hit?.className?.toString() || hit?.tagName) + ' at ' + Math.round(px) + ',' + Math.round(py);
    }
    // A rounded corner is measured where its curve passes (0.3 of its radius in from the box's corner).
    const k = 2 + 0.3 * Math.min(parseFloat(getComputedStyle(b).borderTopLeftRadius) || 0, x.width / 2, x.height / 2);
    for (const [px, py] of [[x.left + k, x.top + k], [x.right - k, x.top + k], [x.left + k, x.bottom - k], [x.right - k, x.bottom - k]]) {
      if (document.elementFromPoint(px, py)?.closest('.gh-ribbon')) return name(b) + ' under the ribbon at ' + Math.round(px) + ',' + Math.round(py);
    }
  }
  return boxes.length + ' items';
})()`;
// The order of the header's items along the line: the mark, the four buttons, the language button (on a
// phone: the mark, the language button, the menu's button), from left to right or from right to left.
const HEADER_ORDER = `(() => {
  const phone = getComputedStyle(document.querySelector('.nav-menu')).display !== 'none';
  const sels = phone ? ['.top .logo', '.langs summary', '.nav-menu summary'] : ['.top .logo', '.top-nav .nav-check', '.top-nav .nav-learn', '.top-nav .nav-docs', '.top-nav .nav-custody', '.top-nav .nav-dl', '.langs summary'];
  const xs = sels.map((s) => { const r = document.querySelector(s).getBoundingClientRect(); return (r.left + r.right) / 2; });
  const rtl = document.documentElement.dir === 'rtl';
  return xs.every((x, i) => i === 0 || (rtl ? x < xs[i - 1] : x > xs[i - 1])) ? '' : 'out of order: ' + xs.map(Math.round).join(','); })()`;
// The open menu on a phone: inside the screen, its four buttons there to click, each icon on the side
// the line starts from; the row of buttons hidden, nothing of it left to click.
const MENU_OPEN = `(() => {
  const w = document.documentElement.clientWidth; const rtl = document.documentElement.dir === 'rtl';
  const row = document.querySelector('.top-nav');
  if (getComputedStyle(row).display !== 'none' || [...row.children].some((a) => a.getBoundingClientRect().width > 0)) return 'the row of buttons is shown';
  const panel = document.querySelector('.menu-panel').getBoundingClientRect();
  if (panel.width === 0 || panel.left < 0 || panel.right > w || panel.bottom > window.innerHeight) return 'the menu runs from ' + Math.round(panel.left) + ' to ' + Math.round(panel.right) + ', down to ' + Math.round(panel.bottom);
  const links = [...document.querySelectorAll('.menu-panel a')];
  if (links.map((a) => a.className).join() !== 'nav-check,nav-learn,nav-docs,nav-custody,nav-dl') return 'the menu holds ' + links.map((a) => a.className).join();
  for (const a of links) {
    const r = a.getBoundingClientRect(); const hit = document.elementFromPoint((r.left + r.right) / 2, (r.top + r.bottom) / 2);
    if (!hit || !a.contains(hit)) return a.className + ' covered by ' + (hit?.className?.toString() || hit?.tagName);
    const icon = a.querySelector('.ic').getBoundingClientRect(); const word = a.querySelector('span').getBoundingClientRect();
    if (rtl ? icon.left < word.right : icon.right > word.left) return a.className + ': its icon after its word';
  }
  return ''; })()`;
// Chrome's own keys, as a keyboard sends them.
const press = async (key, shift = false) => {
  const code = { Enter: 13, Tab: 9 }[key];
  const base = { key, code: key, windowsVirtualKeyCode: code, nativeVirtualKeyCode: code, modifiers: shift ? 8 : 0 };
  await send('Input.dispatchKeyEvent', { type: 'keyDown', ...base, ...(key === 'Enter' ? { text: '\r' } : {}) });
  await send('Input.dispatchKeyEvent', { type: 'keyUp', ...base });
  await sleep(120);
};
const rowWrong = [];
const foldWrong = [];
const keyWrong = [];
const dirWrong = [];
const menuMoved = [];
for (const lang of LANGUAGES) {
  const paths = [lang === 'en' ? 'index.html' : `${lang}/index.html`, downloadPath(lang), custodyPath(lang), learnPath(lang), learnPath(lang, 'public-key-vs-address')];
  for (const path of paths) {
    await send('Page.navigate', { url: `${origin}/${path}` });
    await waitFor(`document.readyState === 'complete' && document.fonts.status === 'loaded'`);
    for (const width of [1280, 1180]) {
      await viewport(width);
      const row = await evaluate(HEADER_ROW);
      if (row !== '7 items') rowWrong.push(`${path}@${width}: ${row}`);
      const order = await evaluate(HEADER_ORDER);
      if (order) dirWrong.push(`${path}@${width}: ${order}`);
    }
    for (const width of [390, 320]) {
      await viewport(width);
      const row = await evaluate(HEADER_ROW);
      if (row !== '3 items') foldWrong.push(`${path}@${width}: ${row}`);
      const order = await evaluate(HEADER_ORDER);
      if (order) dirWrong.push(`${path}@${width}: ${order}`);
      // The keyboard opens the menu, enters it, and closes it; the page under it does not move and
      // nothing is asked.
      const before = [events.filter((e) => e.method === 'Network.requestWillBeSent').length, await evaluate(`Math.round(document.querySelector('main').getBoundingClientRect().top)`)];
      await evaluate(`document.querySelector('.nav-menu summary').focus()`);
      await press('Enter');
      const opened = await evaluate(`document.querySelector('.nav-menu').open`);
      const menu = await evaluate(MENU_OPEN);
      if (menu) foldWrong.push(`${path}@${width} open: ${menu}`);
      await press('Tab');
      const into = await evaluate(`document.activeElement?.matches('.menu-panel .nav-check') ?? false`);
      const after = [events.filter((e) => e.method === 'Network.requestWillBeSent').length, await evaluate(`Math.round(document.querySelector('main').getBoundingClientRect().top)`)];
      await press('Tab', true);
      await press('Enter');
      const closed = await evaluate(`!document.querySelector('.nav-menu').open && !document.querySelector('.menu-panel').checkVisibility()`);
      if (!(opened && into && closed)) keyWrong.push(`${path}@${width}: ${JSON.stringify([opened, into, closed])}`);
      if (after[0] !== before[0] || after[1] !== before[1]) menuMoved.push(`${path}@${width}: ${JSON.stringify([before, after])}`);
    }
  }
}
check('PASSING: on a laptop the header\'s five buttons and the language button are on screen, each answering a click, on every page in every language', rowWrong.filter((x) => / covered | off screen/.test(x)).length === 0, rowWrong.join(' '));
check('DERIVED: at 1280 px (and down to 1180 px) the header holds on one line, every item on one axis, none over another or under the ribbon, on every page in every language', rowWrong.length === 0, rowWrong.join(' '));
check('PASSING: on a phone the keyboard opens the menu (Enter on its button), goes into it (Tab to Check) and closes it, on every page in every language', keyWrong.length === 0, keyWrong.join(' '));
check('BREAKING: on a phone the row of buttons is hidden, nothing of it left to click, and the open menu holds the five buttons inside the screen; the mark, the language button and the menu\'s button hold on one line clear of the ribbon', foldWrong.length === 0, foldWrong.join(' '));
check('NEUTRAL: opening the menu asks for nothing and moves nothing of the page under it', menuMoved.length === 0, menuMoved.join(' '));
check('INVERSE: in Arabic and Hebrew the header runs right to left, on a laptop and in the phone\'s menu, and left to right in the other languages', dirWrong.length === 0, dirWrong.join(' '));

// The language menu, open, in every language: inside the screen of a laptop and of a phone (on a
// phone it once ran 12 px off the screen, on the left, or on the right in Arabic and Hebrew).
const menuOff = [];
for (const lang of LANGUAGES) {
  await viewport(1280);
  await open(lang === 'en' ? 'index.html' : `${lang}/index.html`);
  for (const width of [1280, 390, 320]) {
    await viewport(width);
    const r = await evaluate(`(() => { window.scrollTo(0, 0); const d = document.querySelector('.langs'); d.open = true; const r = d.querySelector('ul').getBoundingClientRect(); d.open = false;
      return [Math.round(r.left), Math.round(r.right), document.documentElement.clientWidth]; })()`);
    if (r[0] < 0 || r[1] > r[2]) menuOff.push(`${lang}@${width}: ${r[0]} to ${r[1]}`);
  }
  if (shots && (lang === 'en' || lang === 'he')) {
    await viewport(390);
    await evaluate(`document.querySelector('.langs').open = true`);
    await shoot(`menu-${lang}-phone`, 390, false);
    await evaluate(`document.querySelector('.langs').open = false`);
  }
}
check('DERIVED: the open language menu stays inside the screen of a laptop and of a phone, in every language', menuOff.length === 0, menuOff.join(' '));

// The learn pages (lot W3), in every language: the list of articles and three articles (commands, long
// addresses, descriptors), in their language and direction, and nothing of them wider than a laptop
// or a phone: no code, no command, no list runs off the screen.
const LEARN_OPENED = ['check-with-your-own-node', 'public-key-vs-address', 'why-bc1q-not-bc1p'];
const learnWrong = [];
const learnWide = [];
const prefixCut = [];
for (const lang of LANGUAGES) {
  for (const slug of [null, ...LEARN_OPENED]) {
    const name = `learn-${lang}-${slug ?? 'list'}`;
    await viewport(1280);
    await send('Page.navigate', { url: `${origin}/${learnPath(lang, slug ?? undefined)}` });
    await waitFor(`document.readyState === 'complete' && document.fonts.status === 'loaded'`);
    const seen = await evaluate(`[document.documentElement.lang, document.documentElement.dir, document.querySelector('h1')?.textContent ?? '', document.querySelectorAll('.learn-cards li').length]`);
    const want = [lang, RTL.has(lang) ? 'rtl' : 'ltr', slug ? plainOf(loadLearn(lang)[slug].title) : load(lang).learn.hub_title, slug ? 4 : ARTICLES.length];
    if (seen.some((v, i) => v !== want[i])) learnWrong.push(`${name}: ${JSON.stringify(seen)}`);
    for (const width of [1280, 390]) {
      await viewport(width);
      const off = await evaluate(`(() => {
        const w = document.documentElement.clientWidth;
        if (document.documentElement.scrollWidth > w) return 'the page is ' + document.documentElement.scrollWidth + ' wide';
        for (const el of document.querySelectorAll('main *, header *, footer *')) {
          const r = el.getBoundingClientRect();
          if (r.width > 0 && (r.right > w + 0.5 || r.left < -0.5)) return el.tagName.toLowerCase() + '.' + el.className + ' from ' + Math.round(r.left) + ' to ' + Math.round(r.right);
        }
        for (const pre of document.querySelectorAll('pre')) if (pre.scrollWidth > pre.clientWidth + 1) return 'a command scrolls: ' + pre.textContent.slice(0, 40);
        return '';
      })()`);
      if (off) learnWide.push(`${name}@${width}: ${off}`);
      const foot = width === 1280 ? await evaluate(FOOT_ROW) : '';
      if (foot) footWrapped.push(`${name}: ${foot}`);
      // Hebrew: a one-letter prefix joined to a Latin word or a code by a hyphen (ל-Taproot) stays
      // on the line of its word. Each such hyphen is measured against the character after it, in
      // its text or the next one (a code, a link).
      if (lang === 'he') {
        const cut = await evaluate(`(() => {
          const nodes = []; const walk = document.createTreeWalker(document.querySelector('main'), NodeFilter.SHOW_TEXT);
          for (let n = walk.nextNode(); n; n = walk.nextNode()) if (n.data.trim() !== '') nodes.push(n);
          const box = (node, at) => { const r = document.createRange(); r.setStart(node, at); r.setEnd(node, at + 1); return r.getClientRects()[0]; };
          for (const [k, n] of nodes.entries()) {
            for (const m of n.data.matchAll(/\\p{Script=Hebrew}[-\\u2011]/gu)) {
              const at = m.index + 1;
              const next = at + 1 < n.data.length ? [n, at + 1] : nodes[k + 1] ? [nodes[k + 1], 0] : null;
              if (!next || /[\\s\\p{Script=Hebrew}]/u.test(next[0].data[next[1]])) continue;
              const a = box(n, at); const b = box(next[0], next[1]);
              if (a && b && Math.abs(a.top - b.top) > a.height / 2) return n.data.slice(Math.max(0, at - 12), at + 1) + ' | ' + next[0].data.slice(next[1], next[1] + 12);
            }
          }
          return '';
        })()`);
        if (cut) prefixCut.push(`${name}@${width}: ${cut}`);
      }
    }
    if (shots) {
      await shoot(name, 1280, false);
      await shoot(`${name}-phone-top`, 390, false);
      if (await evaluate(`(() => { const p = document.querySelector('.prose pre, .prose ul'); if (!p) return false; p.scrollIntoView({ block: 'center', behavior: 'instant' }); return true; })()`)) await shoot(`${name}-phone-code`, 390, false);
      await shoot(`${name}-phone`, 390, true);
    }
  }
}
check('PASSING: in every language the list of articles and three articles open in their language and direction', learnWrong.length === 0, learnWrong.join(' '));
check('DERIVED: no learn page is wider than a laptop or a phone, and none of its codes, commands or lists runs off the screen', learnWide.length === 0, learnWide.join(' '));
check('DERIVED: in Hebrew, on a laptop and a phone, no line of a learn page ends with a prefix cut from its word', prefixCut.length === 0, prefixCut.join(' '));
check('DERIVED: on a laptop the footer holds on one row, on the home page and the learn pages, in every language', footWrapped.length === 0, footWrapped.join(' '));

// The download page, in every language (see the families at the top).
const OFF_SCREEN = `(() => {
  const w = document.documentElement.clientWidth;
  if (document.documentElement.scrollWidth > w) return 'the page is ' + document.documentElement.scrollWidth + ' wide';
  for (const el of document.querySelectorAll('main *, header *, footer *')) {
    const r = el.getBoundingClientRect();
    if (r.width > 0 && (r.right > w + 0.5 || r.left < -0.5)) return el.tagName.toLowerCase() + '.' + el.className + ' from ' + Math.round(r.left) + ' to ' + Math.round(r.right);
  }
  for (const pre of document.querySelectorAll('pre')) if (pre.scrollWidth > pre.clientWidth + 1) return 'a command scrolls: ' + pre.textContent.slice(0, 40);
  return '';
})()`;
// The header's link to the download page: on screen, and a click at its middle reaches it (the corner
// ribbon covers none of it); on a phone, in the menu, opened.
const NAV_FREE = `(() => { window.scrollTo(0, 0); const menu = document.querySelector('.nav-menu'); const phone = getComputedStyle(menu).display !== 'none'; menu.open = phone;
  const a = document.querySelector(phone ? '.menu-panel .nav-dl' : '.top-nav .nav-dl'); if (!a) return 'no link';
  const r = a.getBoundingClientRect(); let out = '';
  if (r.width === 0 || r.bottom > window.innerHeight || r.right > document.documentElement.clientWidth || r.left < 0) out = 'off screen';
  else { const hit = document.elementFromPoint((r.left + r.right) / 2, (r.top + r.bottom) / 2); if (!hit || !a.contains(hit)) out = 'covered by ' + (hit?.className || hit?.tagName); }
  menu.open = false; return out; })()`;
const HERE = { darwin: 'macos', win32: 'windows', linux: 'linux' }[process.platform] ?? null;
const CARDS = `(() => { const y = document.querySelector('.os.yours'); const cards = [...document.querySelectorAll('.os')];
  const first = y ? cards.every((c) => (document.documentElement.dir === 'rtl' ? c.getBoundingClientRect().right <= y.getBoundingClientRect().right + 0.5 : c.getBoundingClientRect().left >= y.getBoundingClientRect().left - 0.5)
    && c.getBoundingClientRect().top >= y.getBoundingClientRect().top - 0.5) : null;
  return [cards.length, y?.dataset.os ?? null, y ? getComputedStyle(y.querySelector('.yours-tag')).display !== 'none' : null, first,
    cards.filter((c) => c !== y).every((c) => c.querySelector('.yours-tag').hidden && [...c.querySelectorAll('.os-get')].every((a) => a.classList.contains('btn-secondary'))),
    y ? [...y.querySelectorAll('.os-get')].every((a) => a.classList.contains('btn-primary')) : null]; })()`;
const dlWrong = [];
const dlWide = [];
const navCovered = [];
const dlAsked = [];
const dlFoot = [];
const censusOff = [];
const CENSUS_OFF = OFF_SCREEN.replace("'main *, header *, footer *'", "'#census, #census *, .census-band, .census-band *'");
const openDownload = async (lang) => {
  await send('Page.navigate', { url: `${origin}/${downloadPath(lang)}` });
  await waitFor(`document.readyState === 'complete' && document.fonts.status === 'loaded'`);
  await sleep(150);
};
for (const lang of LANGUAGES) {
  await viewport(1280);
  const from = events.length;
  await openDownload(lang);
  const seen = await evaluate(`[document.documentElement.lang, document.documentElement.dir, document.querySelector('h1')?.textContent ?? '', document.querySelectorAll('.os-get').length, document.querySelectorAll('.shots img').length, [...document.querySelectorAll('.shots img')].every((i) => i.complete && i.naturalWidth > 0) || 'lazy']`);
  const want = [lang, RTL.has(lang) ? 'rtl' : 'ltr', load(lang).download.h1, 4, 3];
  if (want.some((v, i) => v !== seen[i])) dlWrong.push(`${lang}: ${JSON.stringify(seen)}`);
  const cards = await evaluate(CARDS);
  if (JSON.stringify(cards) !== JSON.stringify([3, HERE, true, true, true, true])) dlWrong.push(`${lang} cards: ${JSON.stringify(cards)}`);
  const asked = events.slice(from).filter((e) => e.method === 'Network.requestWillBeSent').map((e) => e.params.request.url).filter((u) => !u.startsWith(origin) && !u.startsWith('data:'));
  if (asked.length) dlAsked.push(`${lang}: ${asked.join(' ')}`);
  for (const width of [1280, 390]) {
    await viewport(width);
    const off = await evaluate(OFF_SCREEN);
    if (off) dlWide.push(`${lang}@${width}: ${off}`);
    const foot = width === 1280 ? await evaluate(FOOT_ROW) : '';
    if (foot) dlFoot.push(`${lang}: ${foot}`);
    const nav = await evaluate(NAV_FREE);
    if (nav) navCovered.push(`download ${lang}@${width}: ${nav}`);
    const off2 = await evaluate(CENSUS_OFF);
    if (off2) censusOff.push(`download ${lang}@${width}: ${off2}`);
  }
  // The menu of the home page and of the list of articles, in the same language.
  for (const path of [lang === 'en' ? 'index.html' : `${lang}/index.html`, learnPath(lang)]) {
    await send('Page.navigate', { url: `${origin}/${path}` });
    await waitFor(`document.readyState === 'complete'`);
    for (const width of [1280, 390]) {
      await viewport(width);
      const nav = await evaluate(NAV_FREE);
      if (nav) navCovered.push(`${path}@${width}: ${nav}`);
      const off2 = await evaluate(CENSUS_OFF);
      if (off2) censusOff.push(`${path}@${width}: ${off2}`);
    }
    if (shots && !path.includes('learn/') && ['en', 'fr', 'ar'].includes(lang)) {
      for (const width of [1440, 390]) {
        await viewport(width);
        await evaluate(`document.getElementById('census').scrollIntoView({ block: 'start', behavior: 'instant' })`);
        await shoot(`census-${lang}-${width}`, width, false);
      }
    }
  }
  if (shots && ['en', 'fr', 'ar'].includes(lang)) {
    await viewport(1440);
    await openDownload(lang);
    await evaluate(`document.querySelectorAll('img[loading="lazy"]').forEach((i) => { i.loading = 'eager'; })`);
    await waitFor(`[...document.querySelectorAll('.shots img')].every((i) => i.complete && i.naturalWidth > 0)`);
    await shoot(`download-${lang}-1440`, 1440, false);
    await shoot(`download-${lang}-1440-full`, 1440, true);
    await shoot(`download-${lang}-390-top`, 390, false);
    await shoot(`download-${lang}-390-full`, 390, true);
  }
}
check('PASSING: in every language the download page opens in its language and direction, this machine\'s system first, labelled, its button the main one', dlWrong.length === 0, dlWrong.join(' '));
check('NEUTRAL: the download page asks for nothing beyond the site\'s own files', dlAsked.length === 0, dlAsked.join(' '));
check('DERIVED: nothing of the exposure figures runs off the screen, on the home page, the download page and the list of articles, on a laptop and a phone, in every language', censusOff.length === 0, censusOff.join(' '));
check('DERIVED: nothing of the download page is wider than a laptop or a phone and no command runs off the screen, in any language; on a laptop its footer holds on one row', dlWide.length === 0 && dlFoot.length === 0, [...dlWide, ...dlFoot].join(' '));
check('DERIVED: the menu\'s link to the download page is on screen and free of the corner ribbon, on the home page, the articles and the download page, on a laptop and a phone, in every language', navCovered.length === 0, navCovered.join(' '));
// Another system's browser, then a phone's: the page is the same file, only the card put first changes.
const AS = {
  windows: { userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', platform: 'Win32', meta: 'Windows', mobile: false, touch: 0 },
  linux: { userAgent: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', platform: 'Linux x86_64', meta: 'Linux', mobile: false, touch: 0 },
  phone: { userAgent: 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36', platform: 'Linux armv81', meta: 'Android', mobile: true, touch: 5 },
};
const as = async (who) => {
  const a = AS[who];
  await send('Emulation.setUserAgentOverride', { userAgent: a.userAgent, platform: a.platform,
    userAgentMetadata: { brands: [{ brand: 'Chromium', version: '131' }], fullVersion: '131.0.0.0', platform: a.meta, platformVersion: '10.0.0', architecture: 'x86', model: '', mobile: a.mobile } });
  await send('Emulation.setTouchEmulationEnabled', { enabled: a.touch > 0, maxTouchPoints: a.touch || 1 });
};
const others = {};
for (const who of ['windows', 'linux', 'phone']) {
  await as(who);
  await viewport(who === 'phone' ? 390 : 1280);
  await openDownload('en');
  others[who] = await evaluate(CARDS);
  if (shots && who !== 'linux') await shoot(`download-en-as-${who}`, who === 'phone' ? 390 : 1440, false);
}
await send('Emulation.setUserAgentOverride', { userAgent: version['User-Agent'] });
await send('Emulation.setTouchEmulationEnabled', { enabled: false });
check('INVERSE: a Windows browser gets the Windows card first, a Linux one the Linux card', JSON.stringify(others.windows) === JSON.stringify([3, 'windows', true, true, true, true]) && JSON.stringify(others.linux) === JSON.stringify([3, 'linux', true, true, true, true]),
  JSON.stringify([others.windows, others.linux]));
check('BREAKING: a phone\'s browser gets no system put first: the three cards stay alike', JSON.stringify(others.phone) === JSON.stringify([3, null, null, null, true, null]), JSON.stringify(others.phone));
await viewport(1280);

// The page for custodians, the line under every footer and the download page's first launch, in every
// language (see the families at the top).
const FOOT_LINE = `(() => { const p = document.querySelector('.foot-by p'); if (!p) return 'no line';
  const row = Math.max(...[...document.querySelectorAll('.site-foot .wrap > *')].map((e) => e.getBoundingClientRect().bottom));
  const r = p.getBoundingClientRect(); const w = document.documentElement.clientWidth;
  if (r.top < row - 0.5) return 'the line overlaps the row'; if (r.width === 0 || r.left < -0.5 || r.right > w + 0.5) return 'the line runs off the screen';
  const a = p.querySelector('a.foot-project'); if (!a || a.href !== ${JSON.stringify(`${AUTHORS.url}/`)}) return 'the link is ' + (a && a.href);
  return getComputedStyle(p).direction; })()`;
const cuWrong = [];
const cuWide = [];
const cuAsked = [];
const cuDir = [];
const footLine = [];
const launchWrong = [];
for (const lang of LANGUAGES) {
  const dir = RTL.has(lang) ? 'rtl' : 'ltr';
  await viewport(1280);
  const from = events.length;
  await send('Page.navigate', { url: `${origin}/${custodyPath(lang)}` });
  await waitFor(`document.readyState === 'complete' && document.fonts.status === 'loaded'`);
  await evaluate(`document.querySelectorAll('img[loading="lazy"]').forEach((i) => { i.loading = 'eager'; })`);
  await waitFor(`[...document.querySelectorAll('.cu-shot img')].every((i) => i.complete && i.naturalWidth > 0)`);
  const seen = await evaluate(`[document.documentElement.lang, document.documentElement.dir, document.querySelector('h1')?.textContent ?? '', document.querySelectorAll('.cu-shot img').length,
    [...document.querySelectorAll('.cu-shot img')].every((i) => i.naturalWidth > 0), document.querySelectorAll('.cu-sec').length]`);
  const want = [lang, dir, load(lang).custody.h1, 7, true, 7];
  if (want.some((v, i) => v !== seen[i])) cuWrong.push(`${lang}: ${JSON.stringify(seen)}`);
  // The button that writes to the team, in the hero: on the first screen, answering a click at its middle.
  const mail = await evaluate(`(() => { window.scrollTo(0, 0); const a = document.querySelector('.cu-hero .cu-mail'); const r = a.getBoundingClientRect();
    const hit = document.elementFromPoint((r.left + r.right) / 2, (r.top + r.bottom) / 2);
    return [a.getAttribute('href'), r.bottom <= window.innerHeight, !!hit && a.contains(hit)]; })()`);
  if (mail[0] !== MAILTO || !mail[1] || !mail[2]) cuWrong.push(`${lang} mail: ${JSON.stringify(mail)}`);
  const review = await evaluate(`getComputedStyle(document.querySelector('.cu-review')).direction`);
  if (review !== 'ltr') cuDir.push(`${lang}: the review of BIP 362 runs ${review}`);
  for (const width of [1280, 390]) {
    await viewport(width);
    const off = await evaluate(OFF_SCREEN);
    if (off) cuWide.push(`${lang}@${width}: ${off}`);
    const foot = width === 1280 ? await evaluate(FOOT_ROW) : '';
    if (foot) cuWide.push(`${lang}@${width} footer: ${foot}`);
    const line = await evaluate(`(() => { window.scrollTo(0, document.body.scrollHeight); return ${FOOT_LINE}; })()`);
    if (line !== dir) footLine.push(`${custodyPath(lang)}@${width}: ${line}`);
  }
  const asked = events.slice(from).filter((e) => e.method === 'Network.requestWillBeSent').map((e) => e.params.request.url).filter((u) => !u.startsWith(origin) && !u.startsWith('data:'));
  if (asked.length) cuAsked.push(`${lang}: ${asked.join(' ')}`);
  // The line under the footer on every other kind of page.
  for (const path of [lang === 'en' ? 'index.html' : `${lang}/index.html`, downloadPath(lang), learnPath(lang), learnPath(lang, 'address-reuse')]) {
    await send('Page.navigate', { url: `${origin}/${path}` });
    await waitFor(`document.readyState === 'complete'`);
    for (const width of [1280, 390]) {
      await viewport(width);
      const line = await evaluate(`(() => { window.scrollTo(0, document.body.scrollHeight); return ${FOOT_LINE}; })()`);
      if (line !== dir) footLine.push(`${path}@${width}: ${line}`);
    }
  }
  // The download page's first launch: closed when the page opens, open on a click, inside the screen.
  await viewport(1280);
  await openDownload(lang);
  const closed = await evaluate(`(() => { const d = document.querySelector('.first-launch'); return !!d && !d.open && !d.querySelector('.first-launch-body').checkVisibility(); })()`);
  await evaluate(`document.querySelector('.first-launch').scrollIntoView({ block: 'center', behavior: 'instant' })`);
  await click('.first-launch summary');
  const opened = await waitFor(`document.querySelector('.first-launch').open && document.querySelector('.first-launch-body').checkVisibility()`, 3000);
  let offOpen = '';
  for (const width of [1280, 390]) {
    await viewport(width);
    offOpen ||= await evaluate(OFF_SCREEN);
  }
  if (!closed || !opened || offOpen) launchWrong.push(`${lang}: ${JSON.stringify([closed, opened, offOpen])}`);
}
check('PASSING: in every language the page for custodians opens in its language and direction, its seven pictures loaded, its button to write on the first screen and answering a click', cuWrong.length === 0, cuWrong.join(' '));
check('NEUTRAL: the page for custodians asks for nothing beyond the site\'s own files', cuAsked.length === 0, cuAsked.join(' '));
check('DERIVED: nothing of the page for custodians is wider than a laptop or a phone, in any language, and on a laptop its footer holds on one row', cuWide.length === 0, cuWide.join(' '));
check('INVERSE: in every language the review of BIP 362 reads left to right, in English, in a page of either direction', cuDir.length === 0, cuDir.join(' '));
check('DERIVED: on every kind of page, in every language, the line under the footer sits below its row, inside the screen of a laptop and a phone, links the team\'s site, and runs right to left in Arabic and Hebrew only', footLine.length === 0, footLine.join(' '));
check('BREAKING: the download page\'s first launch is closed when the page opens, its steps out of sight; PASSING: a click opens it, and open it fits a laptop and a phone, in every language', launchWrong.length === 0, launchWrong.join(' '));
if (shots) {
  const lazy = `document.querySelectorAll('img[loading="lazy"]').forEach((i) => { i.loading = 'eager'; })`;
  for (const width of [1440, 390]) {
    await viewport(width);
    await send('Page.navigate', { url: `${origin}/${custodyPath('en')}` });
    await waitFor(`document.readyState === 'complete' && document.fonts.status === 'loaded'`);
    await evaluate(lazy);
    await waitFor(`[...document.querySelectorAll('.cu-shot img')].every((i) => i.complete && i.naturalWidth > 0)`);
    await shoot(`custodians-en-${width}-top`, width, false);
    await shoot(`custodians-en-${width}-full`, width, true);
  }
  for (const lang of ['en', 'ar']) {
    await viewport(1440);
    await open(lang === 'en' ? 'index.html' : `${lang}/index.html`);
    if (lang === 'en') await shoot('home-en-1440-custodians', 1440, false);
    for (const width of [1440, 390]) {
      await viewport(width);
      await evaluate(`window.scrollTo(0, document.body.scrollHeight)`);
      await shoot(`footer-${lang}-${width}`, width, false);
    }
  }
  for (const width of [1440, 390]) {
    await viewport(width);
    await openDownload('en');
    await evaluate(`document.getElementById('verify').scrollIntoView({ block: 'start', behavior: 'instant' })`);
    await shoot(`download-en-${width}-verify-closed`, width, false);
    await evaluate(`(() => { const d = document.querySelector('.first-launch'); d.open = true; d.scrollIntoView({ block: 'start', behavior: 'instant' }); })()`);
    await shoot(`download-en-${width}-launch-open`, width, false);
    await evaluate(`document.querySelector('.first-launch').open = false`);
    await shoot(`download-en-${width}-full`, width, true);
  }
}

// The page on BIP 362, in every language, on a laptop and a phone.
const bipWrong = [];
const bipWide = [];
const bipAsked = [];
for (const lang of LANGUAGES) {
  for (const width of [1280, 390]) {
    await viewport(width);
    const first = events.length;
    const ready = await open(lang === 'en' ? 'bip-362/index.html' : `${lang}/bip-362/index.html`);
    await click('.b362-sample[data-id="script-08"]');
    const taproot = await evaluate(`document.querySelector('.b362-card')?.dataset.level ?? ''`);
    await click('.b362-sample[data-id="script-03"]');
    const hashed = await evaluate(`[document.querySelector('.b362-card')?.dataset.level ?? '', document.getElementById('b362-read') !== null, document.querySelector('.b362-bytype code')?.textContent ?? '', document.documentElement.dir]`);
    if (!ready || taproot !== 'EXPOSED_AT_REST' || hashed.join() !== `UNDETERMINED,true,EXPOSED_ON_SPEND,${RTL.has(lang) ? 'rtl' : 'ltr'}`) bipWrong.push(`${lang} ${width}: ${JSON.stringify([ready, taproot, hashed])}`);
    const wide = await evaluate(`document.documentElement.scrollWidth - document.documentElement.clientWidth`);
    if (wide > 0) bipWide.push(`${lang} ${width}: ${wide} px`);
    const cut = await evaluate(`[...document.querySelectorAll('.srv-name')].filter((x) => x.scrollWidth > x.clientWidth).length`);
    if (cut) bipWide.push(`${lang} ${width}: ${cut} server names cut`);
    const foot = width === 1280 ? await evaluate(FOOT_ROW) : '';
    if (foot) bipWide.push(`${lang}: ${foot}`);
    bipAsked.push(...events.slice(first).filter((e) => e.method === 'Network.requestWillBeSent').map((e) => e.params.request.url).filter((u) => !u.startsWith(origin)));
    if (shots && ['en', 'fr', 'ar'].includes(lang)) await shoot(`bip362-${lang}-${width}`, width, true);
  }
}
check('PASSING: in every language the page on BIP 362 loads its module and classifies the BIP\'s samples', bipWrong.length === 0, bipWrong.join(' '));
check('NEUTRAL: the page on BIP 362 asks for nothing beyond the site\'s own files', bipAsked.length === 0, bipAsked.join(' '));
check('DERIVED: nothing of the page on BIP 362 is wider than a laptop or a phone, and on a laptop its footer holds on one row', bipWide.length === 0, bipWide.join(' '));
await viewport(1280);
await open('bip-362/index.html');
await evaluate(`(() => { const i = document.getElementById('b362-input'); i.value = ${JSON.stringify(WIF)}; i.dispatchEvent(new Event('input')); document.getElementById('b362-go').click(); return true; })()`);
const bipSecret = await evaluate(`[document.body.innerText.includes(${JSON.stringify(WIF)}), document.getElementById('b362-input').value, document.querySelector('#b362-result .refusal')?.textContent ?? '']`);
check('BREAKING: the page on BIP 362 refuses a private key, keeps nothing and repeats nothing', !bipSecret[0] && bipSecret[1] === '' && bipSecret[2] === load('en').dyn.secret, JSON.stringify(bipSecret));
// Reading a history without the consent names the missing box and asks no server.
await click('.b362-sample[data-id="script-03"]');
const bipBefore = events.filter((e) => e.method === 'Network.requestWillBeSent').length;
await click('#b362-read');
const bipHint = await waitFor(`document.querySelector('#b362-result .consent-hint')?.textContent === ${JSON.stringify(load('en').bip.consent_needed)} && document.activeElement?.closest('.consent') !== null`);
const bipSent = events.filter((e) => e.method === 'Network.requestWillBeSent').length - bipBefore;
check('BREAKING: the page on BIP 362 reads no history without the consent: the box is named and given the focus, nothing is sent', bipHint && bipSent === 0, JSON.stringify([bipHint, bipSent]));
await click('#b362-result .consent input');
await click('.b362-sample[data-id="script-06"]');
const carried = await evaluate(`document.querySelector('#b362-result .consent input')?.checked`);
check('INVERSE: a consent ticked over one address is asked again for the next', carried === false, String(carried));

// An address the site does not hold, at any depth: the 404 page, styled, its links leading home.
await viewport(1280);
await send('Page.navigate', { url: `${origin}/no/such/page/` });
await waitFor(`document.readyState === 'complete'`);
const notFound = await evaluate(`[document.querySelector('h1')?.textContent ?? '', document.querySelectorAll('.nf-list li').length, getComputedStyle(document.querySelector('h1')).fontWeight,
  document.querySelector('.logo img').naturalWidth > 0, [...document.querySelectorAll('.nf-list a')].every((a) => a.getAttribute('href').startsWith('/'))]`);
const backHome = await evaluate(`fetch(document.querySelector('.nf-list a').href).then((r) => r.status)`);
check('PASSING: an address the site does not hold answers the 404 page, styled at any depth, in the sixteen languages, leading back to the check',
  notFound[0] === load('en').learn.notfound_title && notFound[1] === LANGUAGES.length && notFound[2] === '850' && notFound[3] && notFound[4] && backHome === 200, JSON.stringify([notFound, backHome]));
if (shots) {
  await shoot('404', 1280, true);
  await shoot('404-phone', 390, true);
  for (const lang of ['en', 'ar', 'ja']) {
    await viewport(1280);
    await open(lang === 'en' ? 'index.html' : `${lang}/index.html`);
    await evaluate(`document.getElementById('learn').scrollIntoView({ block: 'start', behavior: 'instant' })`);
    await shoot(`home-learn-${lang}`, 1280, false);
    await evaluate(`document.getElementById('learn').scrollIntoView({ block: 'start', behavior: 'instant' })`);
    await shoot(`home-learn-${lang}-phone`, 390, false);
  }
}

const consoleAfter = events.filter((e) => e.method === 'Runtime.consoleAPICalled' || e.method === 'Runtime.exceptionThrown');
check('DERIVED: the pages write nothing to the console', consoleCalls.length === 0 && consoleAfter.length === consoleCalls.length,
  consoleAfter.map((e) => JSON.stringify(e.params).slice(0, 200)).join(' '));

ws.close();
stopChrome();
server.close();
rmSync(work, { recursive: true, force: true });
const failed = results.filter((ok) => !ok).length;
console.log(`web smoke: ${failed} failed, files served: ${[...new Set(served)].sort().join(', ')}`);
process.exit(failed ? 1 : 0);
