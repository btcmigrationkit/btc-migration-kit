// Third audit, the window, the machine's language: what becomes of a fee rate typed with a decimal
// comma. The window's own page (ui/personal.js) is driven up to "Make the plan" in two web views:
//
//   - a WKWebView, the web view of the macOS application (audit3-webkit.swift, compiled here with
//     swiftc; macOS only), the text given through the web view's own editing command, under an
//     English, a French and a German system (its language and its region, given to the process);
//   - a headless Chrome, the engine of the Windows application's WebView2, the text typed key by key,
//     under this machine's own language and regional format (Chrome's page processes read them from
//     the system: they cannot be given another for a run).
//
// The kit is the real one (serve.mjs, bmk-api, bmk-window-native); the wallet and the facts are the
// vectors' (regtest, test keys). The most fee for one transaction is set to 20,000 sats, the window's
// default on Bitcoin, so that the cap is the one a person has on the real network.
//
//   CHROME_BIN=... AUDIT3_NODE_MODULES=... node --test desktop/dev/audit3-locale.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chrome, idle, personalState, startWindow, toReport, vcase } from './audit3-bench.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const c = vcase('wpkh-at-rest');
const LANGUAGES = ['en-US', 'fr-FR', 'de-DE'];
/** What a person types, and the rate they mean by it. */
const MEANT = { '0,1': 0.1, '1,5': 1.5, '0,15': 0.15, '0.1': 0.1, '1.5': 1.5 };
const TYPED = Object.keys(MEANT);
const CAP = '20000';

const win = await startWindow();
const tmp = mkdtempSync(join(tmpdir(), 'bmk-audit3-webkit-'));
test.after(() => {
  win.stop();
  rmSync(tmp, { recursive: true, force: true });
});

/** The rates Chrome's page plans at for each text typed. */
async function inChrome() {
  const browser = await chrome();
  try {
    const page = await browser.newPage();
    await toReport(page, win.origin, c);
    await page.click('[data-next="migrate-plan"]');
    const out = [];
    for (const typed of TYPED) {
      await page.fill('[data-input="max-fee"]', CAP);
      await page.click('[data-input="fee-rate"]');
      await page.keyboard.press('ControlOrMeta+A');
      await page.keyboard.type(typed);
      const value = await page.inputValue('[data-input="fee-rate"]');
      await page.click('[data-action="make-personal-plan"]');
      await idle(page);
      out.push({ typed, value, ...(await personalState(page, (p, s) => ({ rate: p.plan?.value?.context?.fee_rate_sat_vb ?? null, refused: s.error?.message ?? null }))) });
    }
    return { language: await page.evaluate(() => navigator.language), out };
  } finally {
    await browser.close();
  }
}

/** The same in a WKWebView, or null where there is none to build (not macOS, no swiftc). */
let webkitBin;
function inWebKit(lang) {
  if (process.platform !== 'darwin') return null;
  if (webkitBin === undefined) {
    const built = spawnSync('swiftc', ['-O', join(HERE, 'audit3-webkit.swift'), '-o', join(tmp, 'audit3-webkit')], { encoding: 'utf8' });
    webkitBin = built.status === 0 ? join(tmp, 'audit3-webkit') : null;
  }
  if (!webkitBin) return null;
  const input = JSON.stringify({ network: c.network, wallet: `${c.descriptors.join('\n')}\n${c.destination}\n`, facts: c.facts, maxFee: CAP, typed: TYPED });
  const r = spawnSync(webkitBin, [`${win.origin}/`, join(HERE, 'audit3-webkit-fee.js'), input, '-AppleLanguages', `(${lang})`, '-AppleLocale', lang.replace('-', '_')], { encoding: 'utf8', timeout: 120_000 });
  const line = r.stdout.trim().split('\n').pop() ?? '';
  if (r.status !== 0 || !line.startsWith('{')) throw new Error(`audit3-webkit (${lang}): ${line || r.stderr}`);
  return JSON.parse(line);
}

const seen = { chrome: null, webkit: {} };
try {
  seen.chrome = await inChrome();
  for (const lang of LANGUAGES) seen.webkit[lang] = inWebKit(lang);
} catch (e) {
  win.stop();
  throw e;
}
const line = (where, x) => `${where}: typed ${JSON.stringify(x.typed)}, field ${JSON.stringify(x.value)}, plan at ${x.rate ?? `none (${(x.refused ?? '').slice(0, 60)})`}`;
/**
 * Whether a plan's rate is the one meant: the kit counts a rate in whole sats per 1,000 weight units,
 * rounded up, so a plan asked at 0.15 sat/vB says 0.152 (38 sats per 1,000 weight units).
 */
const meant = (x) => x.rate !== null && x.rate >= MEANT[x.typed] && x.rate - MEANT[x.typed] < 0.004;
/** The texts whose plan was made at another rate than the one meant. */
const misread = (where, out) => out.filter((x) => x.rate !== null && !meant(x)).map((x) => `${where}: ${JSON.stringify(x.typed)} planned at ${x.rate} sat/vB, ${Math.round(x.rate / MEANT[x.typed])} times the ${MEANT[x.typed]} meant`);
const webkit = LANGUAGES.filter((l) => seen.webkit[l]);

test('DERIVED: each system asked for is the one the macOS web view runs under, and the amounts are written the same under each', (t) => {
  for (const lang of webkit) {
    assert.equal(seen.webkit[lang].language, lang);
    assert.deepEqual(seen.webkit[lang].amounts, seen.webkit[webkit[0]].amounts, lang);
    assert.ok(seen.webkit[lang].amounts.includes('50,000 sats'), `${lang}: ${seen.webkit[lang].amounts.join(' | ')}`);
  }
  t.diagnostic(seen.chrome.out.map((x) => line(`chrome, this machine (${seen.chrome.language})`, x)).join('\n'));
  t.diagnostic(webkit.flatMap((l) => seen.webkit[l].out.map((x) => line(`webkit ${l}`, x))).join('\n') || 'no WKWebView on this machine');
  t.diagnostic(webkit.flatMap((l) => seen.webkit[l].custody.map((x) => line(`webkit ${l}, custodian`, x))).join('\n'));
});

// RED: on the macOS application under an English system (the language, whatever the region: a French
// or German person who keeps macOS in English is the case), the web view drops the comma of a rate
// typed "1,5" and the field holds "15": the window's check takes it (a whole number) and the plan is
// made at 15 sat/vB, ten times the rate meant ("0,15" gives 15, a hundred times; "0,1" gives "01",
// read 1). Nothing says the comma was dropped; only the most fee for one transaction bounds the loss.
// Severity: HIGH (a rate read wrong that makes the person overpay).
// Smallest fix that holds: the fee rate fields (personal.js feeChoice, app.js the custodian's plan
// form) as <input type="text" inputmode="decimal"> so that the page reads the text as typed, a single
// comma read as the decimal separator (or refused by name), and makePlan's check refusing a whole
// number written with a leading zero. Changes neither the published vectors nor the crates' API.
test('BREAKING: on the macOS web view, a rate typed with a decimal comma is never planned at another rate', (t) => {
  if (!webkit.length) return t.skip('no WKWebView on this machine (macOS and swiftc needed)');
  assert.deepEqual(webkit.flatMap((l) => misread(`webkit ${l}`, seen.webkit[l].out)), []);
});

// RED: the custodian's plan form has the same field and no check of its own: under an English system
// the macOS web view gives "15" for "1,5" and the plan is made at 15 sat/vB. Severity: MEDIUM (the
// policy's fee limits bound it). Same fix as above; no change of the vectors nor of the crates' API.
test('BREAKING: on the macOS web view, the custodian\'s plan form never plans a rate typed with a comma at another rate', (t) => {
  if (!webkit.length) return t.skip('no WKWebView on this machine (macOS and swiftc needed)');
  assert.deepEqual(webkit.flatMap((l) => misread(`webkit ${l}, custodian`, seen.webkit[l].custody)), []);
});

test('INVERSE: in Chrome, the engine of the Windows web view, under this machine\'s format, a rate typed with a comma is planned at the rate meant or refused', () => {
  assert.deepEqual(misread('chrome', seen.chrome.out), []);
});

test('PASSING: a rate typed with a point is planned at that rate, in every system and both web views', () => {
  for (const [where, out] of [['chrome', seen.chrome.out], ...webkit.map((l) => [`webkit ${l}`, seen.webkit[l].out])]) {
    for (const typed of ['0.1', '1.5']) assert.ok(meant(out.find((x) => x.typed === typed)), `${where} ${typed}`);
  }
});

test('NEUTRAL: under a French or a German system, the macOS web view reads the comma as the decimal separator and the rate is the one meant', (t) => {
  if (!webkit.length) return t.skip('no WKWebView on this machine (macOS and swiftc needed)');
  for (const lang of ['fr-FR', 'de-DE']) {
    for (const typed of ['0,1', '1,5', '0,15']) assert.ok(meant(seen.webkit[lang].out.find((x) => x.typed === typed)), `webkit ${lang} ${typed}`);
  }
});

test('BREAKING: a rate the window\'s own check refuses makes no plan, and the refusal names the rate', async () => {
  const browser = await chrome();
  try {
    const page = await browser.newPage();
    await toReport(page, win.origin, c);
    await page.click('[data-next="migrate-plan"]');
    for (const text of ['', '0.05', '1.2345', '-1', '1e2']) {
      await page.evaluate((value) => { window.kitWindow.personal.form.fee_rate = value; }, text);
      await page.click('[data-action="make-personal-plan"]');
      await idle(page);
      const r = await personalState(page, (p, s) => ({ plan: p.plan, refused: s.error?.message ?? '' }));
      assert.equal(r.plan, null, JSON.stringify(text));
      assert.match(r.refused, /Give a fee rate of at least 0\.1 sat\/vB/, JSON.stringify(text));
    }
  } finally {
    await browser.close();
  }
});
