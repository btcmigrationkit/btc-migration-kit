// Fixes of the third audit, the window in a real browser: one sending per click (fenetre.md n° 6), a
// migration kept until its check says complete (n° 5), Raise the fee on a plan of two transactions and
// the check after held to every version (n° 4), the confirmations named (n° 7), the fee rate fields
// (n° 1 to 3), a server's words folded apart and a transaction a block already holds (serveur.md n° 6
// and 7). The window's own page runs in a headless Chrome in front of the real kit (audit3-bench.mjs);
// the servers are this file's, on this machine; the wallets, facts and answers are the vectors'
// (regtest, test keys).
//
//   CHROME_BIN=... AUDIT3_NODE_MODULES=... node --test desktop/dev/fix3-window.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { KIT, chrome, fakeEsplora, idle, openFile, personalState, readFromServer, startWindow, textOf, toFinalized, toPlan, toReport, toSign, toWallet, vcase } from './audit3-bench.mjs';

const c = vcase('wpkh-at-rest');
const two = vcase('wpkh-per-cluster');
const txid = c.finalized[0].txid;
const KEPT = 'bmk-window-migration';

const win = await startWindow();
const browser = await chrome().catch((e) => { win.stop(); throw e; });
test.after(async () => {
  await browser.close();
  win.stop();
});

const slow = (ms = 400) => new Promise((ok) => { setTimeout(ok, ms); });
const kept = (page) => page.evaluate((k) => localStorage.getItem(k), KEPT);
const posts = (server) => server.seen.filter((x) => x.method === 'POST');
const said = async (page) => (await textOf(page, 'main')).replace(/\s+/g, ' ');
const spends = (plan) => plan.transactions.map((x) => x.inputs.map((y) => y.outpoint));

/** A person's migration of the case read from `server`, up to "Yes, send it" for its one transaction. */
async function toConfirm(page, server) {
  await toWallet(page, win.origin, c);
  await readFromServer(page, server.url, c);
  await toPlan(page, c);
  await toSign(page, c);
  await toFinalized(page, c);
  await page.click('[data-action="p-broadcast-0"]');
  await page.waitForSelector('[data-action="p-broadcast-yes-0"]');
}

/** The window's command `facts` answered with `facts`, as a server that holds them would; every other command as it is. */
async function chainSays(page, facts) {
  await page.route('**/native', async (route) => {
    const body = JSON.parse(route.request().postData() ?? '{}');
    if (body.command !== 'facts') return route.continue();
    return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ result: { facts, summary: 'read', remote: false } }) });
  });
}

/** The facts read after a migration: the case's own, with `utxos` and the tip at `height`. */
function factsAfter(k, height, utxos) {
  const f = JSON.parse(k.after.facts);
  f.tip.height = height;
  f.tip.hash = height.toString(16).padStart(64, '0');
  f.utxos = utxos;
  return JSON.stringify(f);
}
const arrived = (plan, i, height) => ({ height, outpoint: `${plan.transactions[i].txid}:0`, script_pubkey: plan.transactions[i].outputs[0].script_pubkey, value_sats: plan.transactions[i].outputs[0].value_sats });

// ---- One sending per click (fenetre.md n° 6) ---------------------------------------------------------

test('PASSING: one click on "Yes, send it" sends the transaction once, the button disabled while it is sent', async () => {
  const server = await fakeEsplora(async (method, path) => {
    if (method !== 'POST' || path !== '/tx') return null;
    await slow();
    return [200, txid];
  });
  const page = await browser.newPage();
  await toConfirm(page, server);
  await page.click('[data-action="p-broadcast-yes-0"]');
  const during = await page.getAttribute('[data-action="p-broadcast-yes-0"]', 'disabled');
  await page.waitForSelector('[data-action="raise-fee-finalize-0"]');
  await page.close();
  server.close();
  assert.notEqual(during, null, 'disabled while it is sent');
  assert.equal(posts(server).length, 1);
});

test('INVERSE: while a call runs no file is opened, so that nothing read is mixed with another reading', async () => {
  const server = await fakeEsplora(async () => {
    await slow(25);
    return null;
  });
  const page = await browser.newPage();
  await toWallet(page, win.origin, c);
  await page.click('[data-next="chain"]');
  await page.click('[data-source-tab="own"]');
  await page.fill('[data-input="own-address"]', server.url);
  await page.click('[data-action="read-own"]');
  await page.click('[data-source-tab="file"]');
  const chooser = page.waitForEvent('filechooser', { timeout: 600 }).then(() => true, () => false);
  await page.click('[data-open="p-facts"]');
  const opened = await chooser;
  await idle(page);
  const file = await personalState(page, (p, s) => Boolean(s.files['p-facts']));
  await page.close();
  server.close();
  assert.equal(opened, false, 'no file chooser while the chain is read');
  assert.equal(file, false);
});

test('NEUTRAL: a sending the server refused leaves the button live, the next click sends it, and the refusal says not sent with the server\'s words folded apart', async () => {
  let refuse = true;
  const words = 'sendrawtransaction RPC error -26: min relay fee not met, 100 < 141';
  const server = await fakeEsplora((method, path) => (method === 'POST' && path === '/tx' ? (refuse ? [400, words] : [200, txid]) : null));
  const page = await browser.newPage();
  await toConfirm(page, server);
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-error]');
  const title = await textOf(page, '[data-error] b');
  const sentence = await textOf(page, '[data-error] .grow > p');
  const fold = await page.locator('[data-error] [data-said]').textContent();
  refuse = false;
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-action="raise-fee-finalize-0"]');
  await page.close();
  server.close();
  assert.equal(title, 'Not sent');
  assert.equal(sentence, 'the server refused the transaction (HTTP 400)');
  assert.match(fold, /What the server said/);
  assert.match(fold, /not the kit's\. The kit never asks for a recovery phrase or a key\./);
  assert.ok(fold.includes(words), fold);
  assert.equal(posts(server).length, 2);
});

test('PASSING: a server that says a block already holds the transaction is not a refusal: the window says so, and leads to the check after', async () => {
  const server = await fakeEsplora((method, path) => (method === 'POST' && path === '/tx' ? [400, 'sendrawtransaction RPC error -27: Transaction outputs already in utxo set'] : null));
  const page = await browser.newPage();
  await toConfirm(page, server);
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-known="0"]');
  const shown = await textOf(page, '[data-known="0"]');
  const state = await personalState(page, (p, s) => ({ sent: p.sent[0], error: s.error }));
  const next = await page.locator('[data-next="migrate-after"]').count();
  const raise = await page.locator('[data-action="raise-fee-finalize-0"]').count();
  await page.close();
  server.close();
  assert.match(shown, /Already in a block/);
  assert.match(shown, new RegExp(`a block already holds transaction ${txid}`));
  assert.deepEqual(state, { sent: { txid, label: server.url, known: 'block' }, error: null });
  assert.deepEqual({ next, raise }, { next: 1, raise: 0 });
});

// ---- A migration kept until it is complete (fenetre.md n° 5) ----------------------------------------

test('PASSING: loaded again, the window takes the migration back, and step 7 reads the chain again from the same server', async () => {
  const server = await fakeEsplora((method, path) => (method === 'POST' && path === '/tx' ? [200, txid] : null));
  const page = await browser.newPage();
  await toConfirm(page, server);
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-next="migrate-after"]');
  await page.reload();
  await page.waitForSelector('[data-banner="kept-migration"]');
  const offered = await textOf(page, '[data-banner="kept-migration"]');
  const asked = server.seen.length;
  await page.click('[data-action="resume-migration"]');
  await page.click('[data-action="p-check-after"]');
  await idle(page);
  const after = await personalState(page, (p) => ({ step: p.step, checked: Boolean(p.after), sent: p.sent[0].txid, server: p.source.address }));
  const readAgain = server.seen.length - asked;
  await page.close();
  server.close();
  assert.match(offered, /A migration waits for its check/);
  assert.match(offered, new RegExp(txid.slice(0, 6)));
  assert.deepEqual(after, { step: 'migrate-after', checked: true, sent: txid, server: server.url });
  assert.ok(readAgain > 0, 'the chain is read again from the server the migration was read from');
});

test('BREAKING: "Forget it" erases the migration kept, and nothing comes back when the window is loaded again', async () => {
  const server = await fakeEsplora((method, path) => (method === 'POST' && path === '/tx' ? [200, txid] : null));
  const page = await browser.newPage();
  await toConfirm(page, server);
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-next="migrate-after"]');
  await page.reload();
  await page.click('[data-action="forget-migration"]');
  const forgotten = { kept: await kept(page), plan: await personalState(page, (p) => p.plan), banner: await page.locator('[data-banner="kept-migration"]').count() };
  await page.reload();
  const again = { kept: await kept(page), plan: await personalState(page, (p) => p.plan), banner: await page.locator('[data-banner="kept-migration"]').count() };
  await page.close();
  server.close();
  assert.deepEqual(forgotten, { kept: null, plan: null, banner: 0 });
  assert.deepEqual(again, { kept: null, plan: null, banner: 0 });
});

test('NEUTRAL: nothing is kept before a transaction is sent: loaded again, the window starts afresh', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, c);
  await toPlan(page, c);
  await toSign(page, c);
  await toFinalized(page, c);
  const before = await kept(page);
  await page.reload();
  const again = { plan: await personalState(page, (p) => p.plan), step: await personalState(page, (p) => p.step), banner: await page.locator('[data-banner="kept-migration"]').count() };
  await page.close();
  assert.equal(before, null);
  assert.deepEqual(again, { plan: null, step: 'wallet', banner: 0 });
});

test('DERIVED: what is kept is public data only, and it is erased once the check after says complete', async () => {
  const server = await fakeEsplora((method, path) => (method === 'POST' && path === '/tx' ? [200, txid] : null));
  const page = await browser.newPage();
  await toConfirm(page, server);
  const psbt = await personalState(page, (p) => p.psbts.psbts[0].base64);
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-next="migrate-after"]');
  const record = JSON.parse(await kept(page));
  await chainSays(page, c.after.facts);
  await page.click('[data-next="migrate-after"]');
  await page.click('[data-action="p-check-after"]');
  await idle(page);
  const complete = await said(page);
  const afterwards = await kept(page);
  await page.close();
  server.close();
  assert.deepEqual(Object.keys(record).sort(), ['earlier', 'facts', 'fees', 'finalized', 'form', 'format', 'gapLimit', 'minConf', 'network', 'plan', 'report', 'saved', 'sent', 'signer', 'source', 'wallet']);
  assert.equal(record.format, 'bmk-window-migration/1');
  assert.deepEqual(Object.keys(record.finalized), ['0'], 'the transaction sent, finalized, and nothing else of the signer');
  assert.equal(record.finalized[0].txid, txid);
  assert.ok(!JSON.stringify(record).includes(psbt.slice(20, 80)), 'no transaction prepared for the signer');
  assert.match(complete, /The migration is complete/);
  assert.equal(afterwards, null, 'erased once complete');
});

// ---- Raise the fee and the check after (fenetre.md n° 4 and 7) ---------------------------------------

test('PASSING: a fee raised while both transactions waited ends complete when the first confirmed as it was and the second\'s replacement did', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, two);
  await toPlan(page, two);
  const first = await personalState(page, (p) => p.plan.value);
  const before = JSON.parse(two.facts).utxos;
  const tip = JSON.parse(two.facts).tip.height;
  const stays = before.filter((u) => !first.transactions.some((t) => t.inputs.some((i) => i.outpoint === u.outpoint)));
  // Nothing confirmed yet: the chain read again, the fee raised.
  await page.click('[data-step="migrate-after"]');
  await openFile(page, '[data-open="p-facts-after"]', 'after-0.json', factsAfter(two, tip + 1, before));
  await page.waitForSelector('[data-card="p-facts-after"].loaded');
  await page.click('[data-action="p-check-after"]');
  await page.waitForSelector('[data-action="raise-fee-after"]');
  await page.click('[data-action="raise-fee-after"]');
  const raising = await said(page);
  await page.click('[data-action="make-personal-plan"]');
  await page.waitForSelector('[data-plan-outputs]');
  const second = await personalState(page, (p) => p.plan.value);
  // The first transaction confirmed as it was; the second's replacement too.
  await page.click('[data-step="migrate-after"]');
  await openFile(page, '[data-open="p-facts-after"]', 'after-1.json', factsAfter(two, tip + 10, [...stays, arrived(first, 0, tip + 2), arrived(second, 1, tip + 3)]));
  // The card of the facts read after empties when the plan is made again (personal.js STEP_FILES): the file
  // opened here is held once it is read.
  await page.waitForFunction(() => window.kitWindow.state.files['p-facts-after']?.name === 'after-1.json');
  await page.click('[data-action="p-check-after"]');
  await page.waitForFunction(() => window.kitWindow.personal.after);
  const end = await said(page);
  const rows = await page.locator('[data-arrival] tbody tr').count();
  await page.close();
  assert.match(raising, new RegExp(`Raising the fee: 2 to 3 sat/vB The plan is made again from the chain as read at block ${(tip + 1).toLocaleString('en-US')}`));
  assert.deepEqual(spends(second), spends(first), 'nothing had confirmed: the same coins');
  assert.match(end, /The migration is complete/);
  assert.match(end, /The first transaction confirmed/);
  assert.equal(rows, 2, 'each transaction once, in the version that arrived');
});

test('NEUTRAL: with one plan, the check after is the kit\'s own, check for check', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, c);
  await toPlan(page, c);
  await page.click('[data-step="migrate-after"]');
  await openFile(page, '[data-open="p-facts-after"]', 'after.json', c.after.facts);
  await page.waitForSelector('[data-card="p-facts-after"].loaded');
  await page.click('[data-action="p-check-after"]');
  await page.waitForFunction(() => window.kitWindow.personal.after);
  const mine = await personalState(page, (p) => p.after.result);
  const kit = await page.evaluate(() => {
    const k = window.kitWindow;
    return k.rpc('after', { plan: k.personal.plan.text, before: k.personal.report.text, after: k.personal.after.report.text, min_confirmations: 6 });
  });
  await page.close();
  assert.equal(mine.ok, true);
  assert.deepEqual({ ok: mine.ok, checks: mine.checks, levels: mine.levels, deposits: mine.deposits_on_migrated_scripts }, { ok: kit.ok, checks: kit.checks, levels: kit.levels, deposits: kit.deposits_on_migrated_scripts });
});

test('INVERSE: Raise the fee once every planned output arrived raises nothing: the chain is read again first, and the window goes to the check', async () => {
  const server = await fakeEsplora((method, path) => (method === 'POST' && path === '/tx' ? [200, txid] : null));
  const page = await browser.newPage();
  await toConfirm(page, server);
  await page.click('[data-action="p-broadcast-yes-0"]');
  await page.waitForSelector('[data-action="raise-fee-finalize-0"]');
  await chainSays(page, c.after.facts);
  await page.click('[data-action="raise-fee-finalize-0"]');
  await idle(page);
  const state = await personalState(page, (p) => ({ step: p.step, earlier: p.earlier.length, raising: p.raising, plan: p.plan.value.digest }));
  const shown = await said(page);
  await page.close();
  server.close();
  assert.deepEqual(state, { step: 'migrate-after', earlier: 0, raising: null, plan: JSON.parse(c.plan.text).digest });
  assert.match(shown, /The migration is complete/);
});

test('INVERSE: the same coins checked again with more confirmations than they have are not complete, and the arrival says how many', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, c);
  await toPlan(page, c);
  const after = JSON.parse(c.after.facts);
  const arrival = Math.max(...after.utxos.map((u) => u.height));
  await page.click('[data-step="migrate-after"]');
  await openFile(page, '[data-open="p-facts-after"]', 'after.json', factsAfter(c, arrival + 1, after.utxos));
  await page.waitForSelector('[data-card="p-facts-after"].loaded');
  await page.fill('[data-input="min-conf"]', '1');
  await page.click('[data-action="p-check-after"]');
  await page.waitForFunction(() => window.kitWindow.personal.after?.min === 1);
  await page.fill('[data-input="min-conf"]', '6');
  await page.click('[data-action="p-check-after"]');
  await page.waitForFunction(() => window.kitWindow.personal.after?.min === 6);
  const shown = await said(page);
  const table = await textOf(page, '[data-confirmations]');
  await page.close();
  assert.match(shown, /Not complete yet The coins arrived; their transaction needs 6 confirmations: check again later\./);
  assert.equal(table, '2 of 6');
});

test('BREAKING: a number of confirmations that is no whole number is refused, and the check made before stays with its own number', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, c);
  await toPlan(page, c);
  const after = JSON.parse(c.after.facts);
  const arrival = Math.max(...after.utxos.map((u) => u.height));
  await page.click('[data-step="migrate-after"]');
  await openFile(page, '[data-open="p-facts-after"]', 'after.json', factsAfter(c, arrival + 1, after.utxos));
  await page.waitForSelector('[data-card="p-facts-after"].loaded');
  await page.fill('[data-input="min-conf"]', '1');
  await page.click('[data-action="p-check-after"]');
  await page.waitForFunction(() => window.kitWindow.personal.after?.min === 1);
  await page.fill('[data-input="min-conf"]', '1.5');
  await page.click('[data-action="p-check-after"]');
  await page.waitForSelector('[data-error]');
  const refusal = await textOf(page, '[data-error]');
  const shown = await said(page);
  const min = await personalState(page, (p) => p.after.min);
  await page.close();
  // The kit's range of confirmations (bmk-plan MIN_CONFIRMATIONS, BMK-BCAST-07), read from its source.
  const [, least, most] = /pub const MIN_CONFIRMATIONS: RangeInclusive<u64> = (\d+)\.\.=([\d_]+);/.exec(readFileSync(join(KIT, 'crates/bmk-plan/src/after.rs'), 'utf8'));
  const mostWritten = Number(most.replaceAll('_', '')).toLocaleString('en-US');
  assert.ok(refusal.includes(`Give the confirmations needed as a whole number, from ${least} to ${mostWritten}.`), refusal);
  assert.equal(min, 1);
  assert.match(shown, /The migration is complete Every planned output arrived with at least 1 confirmation;/);
});

// ---- The fee rate fields (fenetre.md n° 1 to 3) --------------------------------------------------------

test('PASSING: a rate typed with a comma in the person\'s own form makes the vectors\' plan, to the byte, the field showing it as typed', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, c);
  await page.click('[data-next="migrate-plan"]');
  const destination = await personalState(page, (p) => p.wallet.descriptors.at(-1).checksum);
  await page.click(`[data-destination="${destination}"]`);
  const typed = `${c.plan_args.fee_rate_sat_vb},0`;
  await page.click('[data-input="fee-rate"]');
  await page.keyboard.press('ControlOrMeta+A');
  await page.keyboard.type(typed);
  await page.fill('[data-input="max-fee"]', String(c.plan_args.max_fee_sats));
  await page.click('[data-action="make-personal-plan"]');
  await page.waitForSelector('[data-plan-outputs]');
  const plan = await personalState(page, (p) => p.plan.text);
  const field = await page.inputValue('[data-input="fee-rate"]');
  await page.close();
  assert.equal(plan, c.plan.text);
  assert.equal(field, typed);
});

test('BREAKING: the arrow keys leave the rate as typed, as the wheel does', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, c);
  await page.click('[data-next="migrate-plan"]');
  await page.fill('[data-input="fee-rate"]', '2');
  await page.click('[data-input="fee-rate"]');
  for (let i = 0; i < 5; i += 1) await page.keyboard.press('ArrowUp');
  for (let i = 0; i < 9; i += 1) await page.keyboard.press('ArrowDown');
  const rate = await personalState(page, (p) => p.form.fee_rate);
  await page.close();
  assert.equal(rate, '2');
});

test('INVERSE: the custodian\'s plan form reads a rate typed with a comma as the person\'s own form does', async () => {
  const page = await browser.newPage();
  await page.goto(win.origin);
  await page.click('[data-mode="custody"]');
  const rate = await page.evaluate(async (k) => {
    const w = window.kitWindow;
    const s = w.state;
    const scanned = await w.rpc('scan', { network: k.network, descriptors: [...k.descriptors, k.destination], facts: k.facts, gap_limit: 20 });
    s.files.report = { name: 'report.json', text: scanned.report };
    s.files.facts = { name: 'facts.json', text: k.facts };
    s.step = 'plan';
    s.planTab = 'make';
    w.render();
    return null;
  }, { network: c.network, descriptors: c.descriptors, destination: c.destination, facts: c.facts });
  assert.equal(rate, null);
  await page.fill('[data-input="descriptors"]', `${c.descriptors.join('\n')}\n${c.destination}`);
  await page.fill('[data-input="destination"]', c.destination);
  await page.fill('[data-input="max_fee"]', String(c.plan_args.max_fee_sats));
  await page.click('[data-input="fee_rate"]');
  await page.keyboard.press('ControlOrMeta+A');
  await page.keyboard.type('1,5');
  await page.click('[data-action="make-plan"]');
  await idle(page);
  const planned = await personalState(page, (p, s) => s.plan?.value?.context?.fee_rate_sat_vb ?? s.error?.message ?? null);
  const field = await page.inputValue('[data-input="fee_rate"]');
  await page.close();
  assert.equal(planned, 1.5);
  assert.equal(field, '1,5');
});
