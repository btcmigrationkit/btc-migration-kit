// Fixes of the third audit, the window's fee rate (fenetre.md n° 1, 2 and 3): a rate is read from the
// text typed, never from a web view's number field (the macOS one under an English system drops a
// comma, and the wheel changes a number field): a comma is the decimal separator, a whole number
// written with a leading zero is refused by name, and the custodian's form reads it the same way. In
// node, the page's own functions, nothing asked of the kit.
//
//   node --test desktop/dev/fix3-rate.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { form, makePlan, p, rateInput, readRate, typedRate, upToTenth } from '../ui/personal.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = join(HERE, '..', '..');
const V = JSON.parse(readFileSync(join(KIT, 'vectors/migration/migration-vectors-1.json'), 'utf8'));
const UI = (name) => readFileSync(join(KIT, 'desktop', 'ui', name), 'utf8');

// What the window asks of the kit, recorded: nothing should be.
const calls = [];
globalThis.__TAURI__ = { core: { invoke: async (cmd, args) => { calls.push([cmd, args]); throw new Error('not asked here'); } } };

/** Whether `text` is refused for the reason `why`. */
const refuses = (text, why) => assert.throws(() => readRate(text), { message: why }, JSON.stringify(text));
const NOT_A_RATE = /^Give a fee rate of at least 0\.1 sat\/vB: a whole number or a decimal of at most three places/;

test('PASSING: a rate typed with a comma or a point is the rate meant', () => {
  for (const [text, rate] of [['0,1', 0.1], ['1,5', 1.5], ['0,15', 0.15], ['0,125', 0.125], ['1.5', 1.5], ['2', 2], [' 3,25 ', 3.25], ['12,6', 12.6], ['0', null]]) {
    assert.equal(typedRate(text), rate, JSON.stringify(text));
  }
});

test('BREAKING: a whole number with a leading zero is refused by name, any other text that is no rate in plain words, and the kit is never asked', async () => {
  for (const text of ['01', '015', '00,5', '007', '01.5']) refuses(text, new RegExp(`^${text.replace('.', '\\.')} starts with a zero: give 0\\.1 for a tenth of a sat/vB, or 1 for one\\.$`));
  for (const text of ['', '0', '0,05', '1,2345', '1,5,0', '1.000,5', ',5', '1.', '1e2', '-1', 'two', '1 5']) refuses(text, NOT_A_RATE);
  Object.assign(p, { network: 'regtest', wallet: { descriptors: [], notes: [] }, report: null, facts: null, form: null, plan: null });
  for (const text of ['01', '1,2345']) {
    p.form = null;
    const f = form();
    f.fee_rate = text;
    await assert.rejects(makePlan(), /starts with a zero|Give a fee rate/);
  }
  assert.deepEqual(calls, [], 'nothing asked of the kit');
});

test('NEUTRAL: every rate the vectors plan at, and every rate the window proposes, reads back as itself', () => {
  for (const c of V.cases) assert.equal(readRate(String(c.plan_args.fee_rate_sat_vb)), c.plan_args.fee_rate_sat_vb, c.id);
  for (const estimate of [0.001, 0.1, 0.14, 1.027, 5.2, 12.53, 99.99, 3000.5]) {
    const proposed = upToTenth(estimate);
    assert.equal(readRate(String(proposed)), proposed, String(estimate));
  }
});

test('INVERSE: what the page says beside the field reads the rate as the plan does: the same number, or none where the plan refuses', () => {
  for (const text of ['0,1', '1,5', '2', '1.25', '01', '1,2345', '', 'x']) {
    let planned = null;
    try {
      planned = readRate(text);
    } catch {
      planned = null;
    }
    assert.equal(typedRate(text), planned, JSON.stringify(text));
  }
});

test('DERIVED: every fee rate field of the window, the person\'s and the custodian\'s, is a text field read by readRate, never a number field', () => {
  // The two fields, where they are drawn.
  const personal = UI('personal.js');
  const app = UI('app.js');
  assert.match(personal, /rateInput\(f\.fee_rate, \{ 'data-input': 'fee-rate'/);
  assert.match(app, /rateInput\(f\.fee_rate, \{ 'data-input': 'fee_rate'/);
  assert.match(app, /const rate = readRate\(f\.fee_rate\);[\s\S]{0,700}fee_rate: rate,/, 'the custodian\'s plan is asked at the rate read');
  for (const [name, text] of [['personal.js', personal], ['app.js', app]]) {
    for (const line of text.split('\n').filter((l) => /fee.rate/.test(l) && /type: 'number'/.test(l))) assert.fail(`${name}: a fee rate in a number field: ${line.trim().slice(0, 120)}`);
  }
  // What rateInput draws: a text field, the decimal keyboard asked of a touch screen.
  const made = [];
  globalThis.document = { createElement: (tag) => ({ tag, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, addEventListener() {}, append() {} }) };
  try {
    made.push(rateInput('1,5', { 'data-input': 'fee-rate' }));
  } finally {
    delete globalThis.document;
  }
  assert.equal(made[0].tag, 'input');
  assert.deepEqual({ type: made[0].attrs.type, inputmode: made[0].attrs.inputmode, value: made[0].attrs.value }, { type: 'text', inputmode: 'decimal', value: '1,5' });
});
