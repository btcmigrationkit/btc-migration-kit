// Third audit, the window in a real browser: what comes from outside and is shown (file names, a
// server's words, a facts file's text, a signer's answer), what the page's CSP stops and what it does
// not, what a server's fee estimates can make a plan pay, and the broadcast. The window's own page
// runs in a headless Chrome in front of the real kit (audit3-bench.mjs); the servers are this file's,
// on this machine; the wallets are the vectors' (regtest, test keys).
//
//   CHROME_BIN=... AUDIT3_NODE_MODULES=... node --test desktop/dev/audit3-window.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { chrome, fakeEsplora, idle, openFile, personalState, readFromServer, startWindow, textOf, toFinalized, toPlan, toReport, toSign, toWallet, vcase } from './audit3-bench.mjs';

const c = vcase('wpkh-at-rest');
const EVIL = '<img src=x onerror="window.__pwned=1">';
const EVIL_NAME = `${EVIL}.json`;

const win = await startWindow();
const browser = await chrome().catch((e) => { win.stop(); throw e; });
test.after(async () => {
  await browser.close();
  win.stop();
});

/** What a text read as HTML would have left in the page: a script run, or an element the window never draws. */
const injected = (page) => page.evaluate(() => ({
  ran: window.__pwned ?? null,
  foreign: [...document.querySelectorAll('img, script, iframe, object, embed, form, a, svg[onload], [onerror], [onclick]')]
    .filter((e) => !(e.tagName === 'IMG' && e.getAttribute('src') === 'logo.svg') && !(e.tagName === 'SCRIPT' && e.getAttribute('src') === 'app.js'))
    .map((e) => e.outerHTML.slice(0, 80)),
}));
const CLEAN = { ran: null, foreign: [] };

test('BREAKING: a file name, a server\'s words, a facts file\'s text and a signer\'s answer are shown as text, never read as HTML', async () => {
  const page = await browser.newPage();
  const shown = [];
  const stage = async (what, mustShow) => {
    const text = await textOf(page, '#app');
    if (mustShow) assert.ok(text.includes(EVIL), `${what}: the text from outside is on the screen`);
    assert.deepEqual(await injected(page), CLEAN, what);
    shown.push(`${what}: ${text.includes(EVIL) ? 'shown as text' : 'not repeated'}`);
  };
  // 1. A wallet's text the kit refuses, and a wallet file whose name is markup.
  await page.goto(win.origin);
  await page.click('[data-mode="personal"]');
  await page.click('[data-network="regtest"]');
  await page.fill('[data-input="wallet-text"]', `wpkh(${EVIL})`);
  await page.click('[data-action="read-wallet"]');
  await page.waitForSelector('[data-error]');
  await stage('a descriptor refused', false);
  await page.fill('[data-input="wallet-text"]', '');
  await openFile(page, '[data-open="wallet-file"]', EVIL_NAME, `${c.descriptors[0]}\n${c.destination}\n`);
  await page.waitForSelector('[data-action="clear-wallet-files"]');
  await stage('a wallet file\'s name', true);
  await page.click('[data-action="read-wallet"]');
  await page.waitForSelector('[data-descriptors]');
  // 2. A server that answers markup: as a refusal (500), then as a busy server (429). Corrected in
  // 0.1.3: a server's words are kept out of the window's sentence and its markup is not shown at all
  // (serveur.md n° 6 and 8): the status stands for it, and nothing of it is read as HTML.
  let status = 500;
  const server = await fakeEsplora(() => [status, EVIL]);
  await page.click('[data-next="chain"]');
  await page.click('[data-source-tab="own"]');
  await page.fill('[data-input="own-address"]', server.url);
  await page.click('[data-action="read-own"]');
  await page.waitForSelector('[data-error]');
  await stage('a server\'s refusal', false);
  assert.match(await textOf(page, '[data-error]'), /answered with an error \(HTTP 500\)/);
  assert.ok(!(await page.locator('#app').first().textContent()).includes(EVIL), 'a server\'s markup is not poured into the window');
  status = 429;
  await page.click('[data-action="read-own"]');
  await page.waitForSelector('[data-error="busy"]');
  await stage('a busy server\'s words', false);
  assert.match(await textOf(page, '[data-error]'), /answered with an error \(HTTP 429\)/);
  assert.ok(!(await page.locator('#app').first().textContent()).includes(EVIL), 'a busy server\'s markup is not poured into the window');
  server.close();
  // 3. A facts file whose name and whose own text ("source") are markup: the chain step shows both.
  const facts = JSON.parse(c.facts);
  facts.source = EVIL;
  await page.click('[data-source-tab="file"]');
  await openFile(page, '[data-open="p-facts"]', EVIL_NAME, JSON.stringify(facts));
  await page.waitForSelector('[data-next="report"]');
  await stage('a facts file\'s name and source', true);
  assert.equal((await textOf(page, '#app')).split(EVIL).length - 1, 2, 'the name and the source, both as text');
  // 4. A signer's answer: a file whose name is markup, and a pasted text that is markup.
  await page.click('[data-next="report"]');
  await toPlan(page, c);
  await toSign(page, c);
  await openFile(page, '[data-open="p-answer-0"]', EVIL_NAME, EVIL);
  await page.waitForSelector('[data-p-remove="0-0"]');
  await stage('an answer file\'s name', true);
  assert.equal(await page.getAttribute('[data-p-remove="0-0"]', 'aria-label'), `Remove ${EVIL_NAME}`);
  await page.fill('[data-input="p-answer-0"]', `"><svg onload="window.__pwned=1">`);
  await page.click('[data-action="p-paste-0"]');
  await page.click('[data-next="migrate-finalize"]');
  await page.click('[data-action="p-finalize-0"]');
  await page.waitForSelector('[data-error]');
  await stage('an answer the kit refuses', false);
  console.log(shown.join('\n'));
  await page.close();
});

test('PASSING: the page\'s CSP stops an inline script, a handler written as an attribute, eval, a javascript: address and every request to another origin', async () => {
  const other = await fakeEsplora(() => [200, 'leak']);
  const page = await browser.newPage();
  await page.goto(win.origin);
  const r = await page.evaluate(async (o) => {
    const out = {};
    const pause = (ms) => new Promise((ok) => { setTimeout(ok, ms); });
    const inline = document.createElement('script');
    inline.textContent = 'window.__inline = 1';
    document.body.append(inline);
    out.inline = window.__inline ?? null;
    const button = document.createElement('button');
    button.setAttribute('onclick', 'window.__attribute = 1');
    document.body.append(button);
    button.click();
    out.attribute = window.__attribute ?? null;
    // Run from a timer of the page: what a test's own evaluation runs is let through by the browser.
    await new Promise((ok) => {
      setTimeout(() => {
        try { out.eval = eval('1 + 1'); } catch (e) { out.eval = e.name; }
        try { out.fn = new Function('return 2')(); } catch (e) { out.fn = e.name; }
        ok();
      }, 0);
    });
    const link = document.createElement('a');
    link.href = 'javascript:window.__address = 1';
    document.body.append(link);
    link.click();
    await pause(100);
    out.address = window.__address ?? null;
    out.fetch = await fetch(`${o}/leak-fetch`).then(() => 'sent', () => 'stopped');
    out.image = await new Promise((ok) => { const i = new Image(); i.onload = () => ok('loaded'); i.onerror = () => ok('stopped'); i.src = `${o}/leak-image`; });
    out.script = await new Promise((ok) => { const s = document.createElement('script'); s.onload = () => ok('loaded'); s.onerror = () => ok('stopped'); s.src = `${o}/leak-script.js`; document.body.append(s); });
    const frame = document.createElement('iframe');
    frame.src = `${o}/leak-frame`;
    document.body.append(frame);
    const style = document.createElement('style');
    style.textContent = `body { background: url(${o}/leak-style) }`;
    document.head.append(style);
    const form = document.createElement('form');
    form.action = `${o}/leak-form`;
    form.method = 'post';
    document.body.append(form);
    form.submit();
    await pause(600);
    return out;
  }, other.origin);
  assert.deepEqual(r, { inline: null, attribute: null, eval: 'EvalError', fn: 'EvalError', address: null, fetch: 'stopped', image: 'stopped', script: 'stopped' });
  assert.deepEqual(other.seen.map((x) => x.path), [], 'nothing reached the other origin');
  assert.equal(new URL(page.url()).origin, win.origin, 'the form did not take the window elsewhere');
  await page.close();
  other.close();
});

test('INVERSE: the CSP does not stop the window from being taken to another address, which then holds none of the window\'s commands', async () => {
  // What holds the window is that no text from outside runs (the two cases above): a script, had one
  // run, could leave with what it read in an address. The page that comes then is another origin:
  // the kit's commands are refused to it (src-tauri/tests/audit3_native.rs).
  const other = await fakeEsplora(() => [200, 'another page']);
  const page = await browser.newPage();
  await page.goto(win.origin);
  await Promise.all([page.waitForURL(/leak-navigation/), page.evaluate((o) => { window.location.href = `${o}/leak-navigation?read=in-the-window`; }, other.origin)]);
  // Corrected in 0.1.3 (lot suite-b): what the page asks only; Chrome on Linux asks the other origin for its
  // /favicon.ico of itself, for the page it then shows.
  assert.deepEqual(other.seen.map((x) => x.path).filter((path) => path !== '/favicon.ico'), ['/leak-navigation?read=in-the-window']);
  assert.equal(await page.evaluate(() => typeof window.kitWindow), 'undefined');
  await page.close();
  other.close();
});

test('DERIVED: whatever rate a server estimates, the plan pays no more than the most fee the form shows, and never a rate under 0.1', async () => {
  let estimates = '{"1": 5000, "6": 3000.5, "144": 2500}';
  const server = await fakeEsplora((method, path) => (path === '/fee-estimates' ? [200, estimates] : null));
  const page = await browser.newPage();
  await toWallet(page, win.origin, c);
  await readFromServer(page, server.url, c);
  await page.click('[data-next="migrate-plan"]');
  assert.equal(await page.inputValue('[data-input="fee-rate"]'), '3000.5', 'the server\'s estimate is proposed as it is');
  assert.equal(await page.inputValue('[data-input="max-fee"]'), '2000');
  await page.click('[data-action="make-personal-plan"]');
  await page.waitForSelector('[data-error]');
  assert.equal(await personalState(page, (p) => p.plan), null);
  assert.match(await textOf(page, '[data-error]'), /more than|lower the fee rate/);
  // An estimate under the lowest rate a node relays: proposed as 0.1, never less.
  estimates = '{"1": 0.004, "6": 0.002, "144": 0.001}';
  await page.click('[data-step="chain"]');
  await page.click('[data-action="read-own"]');
  await idle(page);
  await page.waitForSelector('[data-next="report"]');
  assert.equal(await personalState(page, (p) => p.form.fee_rate), '0.1');
  await page.close();
  server.close();
});

// Fixed in 0.1.3: the fee rate is a text field read as typed (personal.js rateInput and readRate), which
// the wheel and the arrow keys leave alone; so is the custodian's (app.js makePlanForm).
test('BREAKING: scrolling with the pointer over the fee rate field leaves the rate as typed', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, c);
  await page.click('[data-next="migrate-plan"]');
  await page.fill('[data-input="fee-rate"]', '2');
  await page.click('[data-input="fee-rate"]');
  const box = await page.locator('[data-input="fee-rate"]').boundingBox();
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  const rate = () => personalState(page, (p) => p.form.fee_rate);
  for (let i = 0; i < 10; i += 1) await page.mouse.wheel(0, -30);
  await page.waitForTimeout(300);
  const up = await rate();
  for (let i = 0; i < 40; i += 1) await page.mouse.wheel(0, 30);
  await page.waitForTimeout(300);
  const down = await rate();
  await page.close();
  assert.deepEqual({ up, down }, { up: '2', down: '2' }, `typed 2 sat/vB; after ten steps of the wheel up: ${up}; after forty down: ${down}`);
});

/** A person's migration read from `server`, up to "Yes, send it" for its one transaction. */
async function toConfirm(page, server) {
  await toWallet(page, win.origin, c);
  await readFromServer(page, server.url, c);
  await toPlan(page, c);
  await toSign(page, c);
  await toFinalized(page, c);
  await page.click('[data-action="p-broadcast-0"]');
  await page.waitForSelector('[data-action="p-broadcast-yes-0"]');
}
const txid = c.finalized[0].txid;
const slow = () => new Promise((ok) => { setTimeout(ok, 400); });

test('PASSING: what is sent is the plan\'s finalized transaction, to the byte, once the person said yes, and the banner before it says what it pays', async () => {
  const server = await fakeEsplora((method, path) => (method === 'POST' && path === '/tx' ? [200, txid] : null));
  const page = await browser.newPage();
  await toConfirm(page, server);
  assert.equal(server.seen.filter((x) => x.method === 'POST').length, 0, 'nothing is sent before the yes');
  const plan = JSON.parse(c.plan.text).transactions[0];
  const out = plan.outputs.reduce((n, o) => n + o.value_sats, 0);
  // Corrected in 0.1.3 (lot suite-b): the window writes the groups of an amount's digits apart by a narrow
  // no-break space (U+202F), never a comma, so that no amount reads as a decimal (plain.js, amount).
  const amount = (x) => Number(x).toLocaleString('en-US').replace(/,/g, '\u202f');
  assert.match(await textOf(page, '[data-confirm="0"]'), new RegExp(`${amount(out)} sats to your new address, ${amount(plan.fee_sats)} sats of fee`));
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-action="raise-fee-finalize-0"]');
  const posts = server.seen.filter((x) => x.method === 'POST');
  assert.deepEqual(posts.map((x) => [x.path, x.body]), [['/tx', c.finalized[0].hex]]);
  assert.match(await textOf(page, '[data-p-tx="0"]'), new RegExp(`Sent through http://127\\.0\\.0\\.1:\\d+/api.*Transaction ${txid}`, 's'));
  await page.close();
  server.close();
});

// Fixed in 0.1.3: run() runs one call at a time and ignores a click while one runs (app.js run), and
// "Yes, send it" is disabled while it sends (personal.js finalizePage).
test('BREAKING: a double click on "Yes, send it" sends the transaction once', async () => {
  const server = await fakeEsplora(async (method, path) => {
    if (method !== 'POST' || path !== '/tx') return null;
    await slow();
    return [200, txid];
  });
  const page = await browser.newPage();
  await toConfirm(page, server);
  await page.dblclick('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-action="raise-fee-finalize-0"]');
  await slow();
  await idle(page);
  const posts = server.seen.filter((x) => x.method === 'POST');
  assert.deepEqual([...new Set(posts.map((x) => x.body))], [c.finalized[0].hex], 'every sending carries the same transaction');
  assert.equal(posts.length, 1, `the transaction was sent ${posts.length} times`);
  await page.close();
  server.close();
});

test('BREAKING: a server\'s refusal of the transaction is shown as text, the transaction is not said sent, and it can be sent again', async () => {
  let refuse = true;
  const server = await fakeEsplora((method, path) => (method === 'POST' && path === '/tx' ? (refuse ? [400, EVIL] : [200, txid]) : null));
  const page = await browser.newPage();
  await toConfirm(page, server);
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-error]');
  const text = await textOf(page, '#app');
  // Corrected in 0.1.3: the server's words are kept out of the window's sentence, and markup is not
  // shown at all (serveur.md n° 6 and 8); the status says the refusal.
  assert.ok(text.includes('the server refused the transaction (HTTP 400)'), text.slice(0, 300));
  assert.ok(!(await page.locator('#app').first().textContent()).includes(EVIL), 'the server\'s markup is not poured into the window');
  assert.deepEqual(await injected(page), CLEAN);
  assert.deepEqual(await personalState(page, (p) => p.sent), {});
  assert.ok(!text.includes('Sent through'));
  refuse = false;
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-action="raise-fee-finalize-0"]');
  assert.equal(await personalState(page, (p) => p.sent[0].txid), txid);
  await page.close();
  server.close();
});

// Fixed in 0.1.3: once a transaction is sent and until the check after says complete, the window keeps
// the migration's public data in the web view's storage and takes it back when it opens, on step 7
// (personal.js keepMigration, resumeKept; the first page offers to check it or forget it).
test('INVERSE: closed and opened again while its transaction waits, the window can still check the arrival of what it sent', async () => {
  const server = await fakeEsplora((method, path) => (method === 'POST' && path === '/tx' ? [200, txid] : null));
  const page = await browser.newPage();
  await toConfirm(page, server);
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-next="migrate-after"]');
  const asked = await page.evaluate(() => { const e = new Event('beforeunload', { cancelable: true }); window.dispatchEvent(e); return e.defaultPrevented; });
  await page.reload();
  await page.click('[data-mode="personal"]');
  await page.click('[data-step="migrate-after"]');
  const after = await textOf(page, 'main');
  const canResume = (await personalState(page, (p) => Boolean(p.plan))) || (await page.locator('main [data-open]').count()) > 0;
  server.close();
  await page.close();
  assert.ok(canResume, `after the window opened again, step 7 says: ${after.replace(/\s+/g, ' ').match(/No plan yet.*/)?.[0] ?? after.slice(0, 120)}; asked before closing: ${asked}`);
});

test('NEUTRAL: the custodian\'s window shows a file\'s name and a refused file\'s text as text, and asks no other origin', async () => {
  const page = await browser.newPage();
  const elsewhere = [];
  page.on('request', (r) => { if (new URL(r.url()).origin !== win.origin && !r.url().startsWith('blob:') && !r.url().startsWith('data:')) elsewhere.push(r.url()); });
  await page.goto(win.origin);
  await page.click('[data-mode="custody"]');
  await openFile(page, '[data-open="policy"]', EVIL_NAME, JSON.stringify({ format: EVIL, note: EVIL }));
  await page.waitForSelector('[data-error]');
  const text = await textOf(page, '#app');
  assert.ok(text.includes(EVIL_NAME), 'the file\'s name is on the screen');
  assert.deepEqual(await injected(page), CLEAN);
  await openFile(page, '[data-open="approvals"]', EVIL_NAME, `${EVIL}\n`);
  await idle(page);
  await page.click('[data-step="log"]');
  await idle(page);
  assert.deepEqual(await injected(page), CLEAN);
  assert.deepEqual(elsewhere, []);
  await page.close();
});
