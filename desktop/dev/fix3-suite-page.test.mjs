// Correction of audit 3, lot "suite-b": the window's page in node, without a browser nor the kit, in five
// families for each of four corrections (fenetre.md section 5, correction-fenetre.md section 8,
// correction-serveur.md section 6 of the third audit):
//
//   A. the files a step reads are cleared with its data (clearFrom and state.files), the chain data's own
//      card keeping the file it opens and reads;
//   B. a field changed after the plan is said on the plan and before the signer, and once a transaction
//      of the plan was sent its form stays as the plan was made (Raise the fee makes it again);
//   C. amounts written 50 000 sats, a narrow no-break space between the groups of digits, never a comma
//      a reader whose language writes a decimal comma could take for one;
//   D. the plan shows its lock time, the block of the chain's tip its transactions are locked to;
//   E. a migration that sent a transaction is erased only by complete or by Forget it (decision of 14/12);
//   F. a key the window's command refuses as a secret (since lot suite-a, a BIP 38 key and an extended
//      private key cut by a line break too: desktop/src-tauri/tests/fix3_suite_keys.rs) leaves nothing in
//      the field or the files.
//
// The kit's answers are written here as the kit gives them; the vectors' plans and transactions are read
// for D. A small document stands for the browser's, its listeners kept so that a click can be made.
//
//   node --test desktop/dev/fix3-suite-page.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { count, custodyChanges, custodyForm, render, sats, state } from '../ui/app.js';
import {
  KEPT_REFUSAL, PERSONAL_PAGES, PERSONAL_STEPS, STEP_FILES, clearFrom, form, formChanges, keptReason, makePlan, p, planSent, raiseFee, toKeep,
} from '../ui/personal.js';
import { SMALL, SMALL_SATS, afterCheck, amount, custodyDetail, formChangedNote, lockTimeNote, plainRefusal } from '../ui/plain.js';

const KIT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');

// ---- A small document ------------------------------------------------------------------------------
class Node0 {
  get textContent() { return ''; }
}
class Text0 extends Node0 {
  constructor(t) { super(); this.t = t; }
  get textContent() { return this.t; }
}
class Element0 extends Node0 {
  constructor(tag) { super(); this.tag = tag; this.kids = []; this.attrs = {}; this.className = ''; this.on = {}; }
  append(...kids) { for (const k of kids) this.kids.push(k instanceof Node0 ? k : new Text0(String(k))); }
  replaceChildren(...kids) { this.kids = []; this.append(...kids); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  addEventListener(type, f) { this.on[type] = f; }
  remove() {}
  click() {}
  get textContent() { return this.kids.map((k) => k.textContent).join(' '); }
}
globalThis.Node = Node0;
const root = Object.assign(new Element0('div'), { querySelector: () => null, classList: { add() {}, remove() {} } });
const body = new Element0('body');
globalThis.document = { createElement: (t) => new Element0(t), createElementNS: (_, t) => new Element0(t), createTextNode: (s) => new Text0(s), getElementById: () => root, body };
const all = (nodes) => nodes.flat(Infinity).filter(Boolean).flatMap((n) => [n, ...(n.kids ? all(n.kids) : [])]);
/** The text of nodes, as drawn: its own characters, the narrow no-break space of amounts kept. */
const raw = (nodes) => nodes.flat(Infinity).filter(Boolean).map((n) => n.textContent).join(' ');
const textOf = (nodes) => raw(nodes).replace(/[ \t\n]+/g, ' ');
const find = (nodes, attr, value) => all(nodes).find((n) => n.attrs?.[attr] === value);
const page = (step) => PERSONAL_PAGES[step]();

// ---- The kit, as it answers ------------------------------------------------------------------------
/** The calls the window made, in order: [command or method, params]. */
const calls = [];
const answers = {};
globalThis.__TAURI__ = {
  core: {
    invoke: async (cmd, args) => {
      const [name, params] = cmd === 'rpc' ? [args.method, args.params] : [cmd, args.params];
      calls.push([name, params]);
      if (!answers[name]) throw { kind: 'usage', message: `${name} is not answered here` };
      return answers[name](params);
    },
  },
};

const WALLET = {
  network: 'regtest',
  descriptors: [
    { descriptor: 'wpkh([73c5da0a/84h/1h/0h]tpubA/0/*)#aaaaaaaa', checksum: 'aaaaaaaa', type: 'wpkh', path: 'receive', ranged: true, destination: true },
    { descriptor: 'wpkh([73c5da0a/84h/1h/0h]tpubA/1/*)#bbbbbbbb', checksum: 'bbbbbbbb', type: 'wpkh', path: 'change', ranged: true, destination: true },
  ],
  notes: [],
};
const level = (outputs, value_sats, action) => ({ outputs, value_sats, action });
/** A report at block `tip`, from a complete history or a server's partial one. */
function report(tip = 300, history = 'complete') {
  const outputs = [
    { outpoint: `${'a'.repeat(64)}:0`, script_pubkey: '0014aa', address: 'bcrt1qold', value_sats: 50_000, level: 'EXPOSED_AT_REST', action: 'MIGRATE', source: { input: 0 } },
    { outpoint: `${'c'.repeat(64)}:1`, script_pubkey: '0014cc', address: 'bcrt1qunknown', value_sats: 1_234_567, level: history === 'partial' ? 'UNDETERMINED' : 'EXPOSED_ON_SPEND', action: history === 'partial' ? 'MIGRATE' : 'SWEEP_WHEN_SPENDING', source: { input: 0 } },
  ];
  const value = {
    facts: { tip: { height: tip, hash: '00'.repeat(32) }, history, source: 'From a facts file.' },
    summary: {
      total: { outputs: 2, value_sats: 1_284_567 },
      by_level: { EXPOSED_AT_REST: level(1, 50_000, 'MIGRATE'), UNDETERMINED: level(history === 'partial' ? 1 : 0, history === 'partial' ? 1_234_567 : 0, 'MIGRATE'), EXPOSED_ON_SPEND: level(history === 'partial' ? 0 : 1, history === 'partial' ? 0 : 1_234_567, 'SWEEP_WHEN_SPENDING'), NOT_EXPOSED: level(0, 0, 'NONE') },
    },
    outputs,
    warnings: [],
  };
  return { text: JSON.stringify(value), value };
}
/** The plan the kit makes, at `rate`, locked at `lock`. */
function planValue(rate = 2, lock = 300) {
  return {
    format: 'migration-plan/1',
    digest: 'd'.repeat(64),
    context: { network: 'regtest', fee_rate_sat_vb: rate, max_fee_sats: 20_000, lock_time: lock },
    transactions: [{ txid: 'f'.repeat(64), inputs: [{ outpoint: `${'a'.repeat(64)}:0`, script_pubkey: '0014aa', value_sats: 50_000 }], outputs: [{ script_pubkey: '0014bb', value_sats: 49_718, index: 0 }], fee_sats: 282, vsize_max: 141 }],
    kept: [],
    warnings: [],
  };
}
/**
 * The chain data read after a sending, and the kit's check after of the plan against them: not complete
 * (the transaction neither arrived nor found), or complete. Since the external audit's cross-crate step
 * (BMK-BCAST-13) the kit's answer names each transaction's family across the versions of the plan
 * (`transactions`), which the window reads instead of working it out again: one plan here, one family.
 */
const AFTER = JSON.stringify({ chain: 'after' });
const ONLY_TRANSACTION = { version: 0, index: 0, name: 'tx-0' };
const checksAfter = (ok) => ({
  ok,
  alert: false,
  checks: [
    { name: 'the second report was read at a later tip', ok: true, detail: '300 then 305' },
    { name: 'a spent output is gone', ok, detail: `${'a'.repeat(64)}:0` },
    { name: 'a planned output arrived, script and amount, confirmed enough', ok, detail: '0014bb: 49718 sats, 0 confirmation(s), 6 asked' },
  ],
  levels: [],
  deposits_on_migrated_scripts: [],
  spent_elsewhere: [],
  transactions: [{ members: [ONLY_TRANSACTION], counted: ONLY_TRANSACTION, arrived: ok, found: ok }],
  notes: [],
});
answers.wallet = () => WALLET;
answers.scan = (params) => ({ report: (params.facts === AFTER ? report(305) : report()).text });
answers.facts = () => ({ facts: AFTER, summary: 'read', remote: false });
answers.fees = () => ({ server: '127.0.0.1', fast: null, normal: null, slow: null });
answers.after = () => checksAfter(false);
answers.plan = (params) => ({ plan: JSON.stringify(planValue(params.fee_rate)), freshness: 'complete history', warnings: [] });
answers.addresses = (params) => params.scripts.map(() => 'bcrt1qnew');

/** A state of the window's own, new each time: a test never shares an array or an object with another. */
const fresh = () => ({ step: 'migrate-plan', network: 'regtest', text: '', sourceTab: 'file', gapLimit: '20', minConf: '6', fees: null, form: null, plan: null, earlier: [], raising: null, reading: null, psbts: null, answers: {}, pasted: {}, finalized: {}, sent: {}, confirm: null, after: null });
/** The window at its plan, from a facts file of a complete history (or a partial one). */
function atPlan(history = 'complete') {
  Object.assign(p, fresh(), { wallet: WALLET, facts: '{"facts":1}', report: report(300, history), source: { kind: 'file', label: null } });
  for (const k of Object.keys(state.files)) delete state.files[k];
  Object.assign(state, { mode: 'personal', error: null, busy: false });
  calls.length = 0;
  const f = form();
  f.fee_rate = '2';
  return f;
}
const file = (name, text) => ({ name, text });

// ---- A. The files a step reads go with its data ------------------------------------------------------

test('PASSING: another wallet read, the cards of the steps after it show no file open any more, the wallet\'s own files stay', async () => {
  atPlan();
  Object.assign(state.files, { 'wallet-file-0': file('wallet.txt', 'x'), 'p-facts': file('facts.json', '{}'), 'p-labels': file('labels.jsonl', '{}'), 'p-prev': file('prev.txt', '00'), 'p-answer-0': file('signed.psbt', 'x'), 'p-facts-after': file('after.json', '{}') });
  p.step = 'wallet';
  await find(page('wallet'), 'data-action', 'read-wallet').on.click();
  assert.equal(state.error, null);
  assert.deepEqual(Object.keys(state.files), ['wallet-file-0']);
  p.sourceTab = 'file';
  const card = find(page('chain'), 'data-card', 'p-facts');
  assert.ok(!card.className.includes('loaded'), card.className);
  assert.match(textOf([card]), /Open/);
});

// Fixed in 0.1.3: the facts card clears the step before it keeping the file it opened (personal.js,
// chainPage: clearFrom('chain', 'p-facts')).
test('BREAKING: the chain data\'s own card reads the file it opens: the clearing before the reading keeps that file', async () => {
  atPlan();
  p.facts = null;
  p.report = null;
  state.files['p-facts'] = file('old.json', '{"old":1}');
  const opener = find(page('chain'), 'data-open', 'p-facts');
  opener.on.click();
  const input = body.kids.at(-1);
  assert.equal(input.attrs['data-file'], 'p-facts');
  input.files = [{ name: 'facts.json', text: async () => '{"new":1}' }];
  await input.on.change();
  assert.equal(state.error, null, JSON.stringify(state.error));
  assert.equal(p.facts, '{"new":1}', 'the file opened is the one read');
  assert.equal(state.files['p-facts'].name, 'facts.json');
  assert.ok(p.report, 'and scanned');
  assert.ok(find(page('chain'), 'data-card', 'p-facts').className.includes('loaded'));
});

test('NEUTRAL: a plan made again leaves the files of the steps before it, and the labels reach the kit', async () => {
  const f = atPlan();
  f.per_cluster = true;
  const labels = '{"type":"addr","ref":"bcrt1qold","label":"savings"}\n';
  Object.assign(state.files, { 'wallet-file-0': file('wallet.txt', 'x'), 'p-facts': file('facts.json', '{}'), 'p-prev': file('prev.txt', '00'), 'p-labels': file('labels.jsonl', labels) });
  await makePlan();
  await makePlan();
  const asked = calls.filter(([name]) => name === 'plan');
  assert.equal(asked.length, 2);
  for (const [, params] of asked) assert.equal(params.labels, labels);
  assert.deepEqual(Object.keys(state.files).sort(), ['p-facts', 'p-labels', 'p-prev', 'wallet-file-0']);
});

test('INVERSE: Raise the fee takes the files of the steps after the plan, keeps those before it, and the chain data\'s card names the file read after', async () => {
  atPlan();
  await makePlan();
  const afterText = JSON.stringify({ after: 1 });
  Object.assign(state.files, { 'p-facts': file('facts.json', '{}'), 'p-prev': file('prev.txt', '00'), 'p-labels': file('labels.jsonl', '{}'), 'p-answer-0': file('signed.psbt', 'x'), 'p-facts-after': file('after.json', afterText) });
  p.sent = { 0: { txid: 'f'.repeat(64), label: null } };
  p.after = { facts: afterText, report: report(305), min: 6, result: { ok: false, checks: [], levels: [], deposits_on_migrated_scripts: [] }, plan: null, rows: [], replaced: 0, waiting: [{ txids: ['f'.repeat(64)] }] };
  await raiseFee();
  assert.equal(p.step, 'migrate-plan');
  assert.equal(p.facts, afterText);
  assert.equal(state.files['p-facts'].name, 'after.json', 'the chain data planned from is the file read after');
  assert.deepEqual(Object.keys(state.files).sort(), ['p-facts', 'p-labels', 'p-prev']);
  assert.equal(p.earlier.length, 1, 'what was sent stays, with the plan it replaces');
});

test('DERIVED: whatever step a change clears from, a file stays exactly when its step comes before it, and the file named to keep stays', () => {
  const order = PERSONAL_STEPS.map(([id]) => id);
  const keys = ['wallet-file-0', 'p-labels', 'p-facts', 'p-prev', 'p-answer-0', 'p-answer-1', 'p-facts-after'];
  const stepOf = (k) => STEP_FILES.find(([, ks]) => ks.some((x) => (x.endsWith('-') ? k.startsWith(x) : k === x)))?.[0];
  for (const step of order) {
    for (const keep of [null, 'p-facts']) {
      atPlan();
      for (const k of keys) state.files[k] = file(`${k}.txt`, k);
      clearFrom(step, keep);
      for (const k of keys) {
        const from = stepOf(k);
        const stays = k === keep || from === undefined || order.indexOf(from) < order.indexOf(step);
        assert.equal(k in state.files, stays, `${k} after a change at ${step}, ${keep ?? 'nothing'} kept`);
      }
      // No card shows a file whose data is gone: the chain data's card is open exactly while its data are held.
      if (keep === null) assert.equal('p-facts' in state.files, p.facts !== null, step);
    }
  }
});

// ---- B. A field changed after the plan, and a plan sent -----------------------------------------------

// Fixed in 0.1.3: the plan keeps what it was made with (personal.js, makePlan, madeWith), and the plan and
// signing steps say what changed since (formChanges, changedBanner; plain.js, formChangedNote).
test('PASSING: a field changed after the plan is named on the plan and before the signer, until the plan is made again', async () => {
  const f = atPlan();
  await makePlan();
  assert.equal(find(page('migrate-plan'), 'data-banner', 'form-changed'), undefined);
  f.fee_rate = '3';
  f.max_fee = '30000';
  for (const step of ['migrate-plan', 'migrate-sign']) {
    const banner = find(page(step), 'data-banner', 'form-changed');
    assert.ok(banner, step);
    assert.match(textOf([banner]), /The form changed after this plan was made The fee rate and the most fee for one transaction: not what the plan below was made with\. Make the plan again for the change to count; until then, it is the plan below that will be signed\./);
  }
  await makePlan();
  assert.deepEqual(formChanges(), []);
  assert.equal(find(page('migrate-plan'), 'data-banner', 'form-changed'), undefined);
  assert.equal(p.plan.value.context.fee_rate_sat_vb, 3);
});

// Fixed in 0.1.3: once a transaction of the plan was sent, its form is drawn disabled and makePlan refuses
// (personal.js, planSent): before, the destination, the speeds and the boxes cleared the plan and what it sent.
test('BREAKING: once a transaction of the plan was sent, no field can make the plan again, and what was sent stays', async () => {
  atPlan('partial');
  p.fees = { server: 'mempool.space', fast: { blocks: 1, sat_vb: 9 }, normal: { blocks: 6, sat_vb: 4 }, slow: { blocks: 144, sat_vb: 1 } };
  await makePlan();
  const plan = p.plan;
  const sent = { 0: { txid: 'f'.repeat(64), label: 'mempool.space' } };
  p.sent = { ...sent };
  assert.equal(planSent(), true);
  const drawn = page('migrate-plan');
  assert.match(textOf(drawn), /A transaction of this plan was sent/);
  // Text nodes carry no attributes: read them as absent.
  const controls = all(drawn).filter((n) => n.attrs?.['data-destination'] || n.attrs?.['data-speed'] || ['make-personal-plan'].includes(n.attrs?.['data-action']) || ['fee-rate', 'max-fee', 'per-cluster', 'include-small', 'move-unknown'].includes(n.attrs?.['data-input']));
  assert.ok(controls.length >= 9, `${controls.length} controls`);
  for (const c of controls) assert.equal(c.attrs.disabled, '', JSON.stringify(c.attrs));
  await assert.rejects(makePlan(), /A transaction of this plan was sent: to pay a higher fee, Raise the fee/);
  assert.equal(p.plan, plan);
  assert.deepEqual(p.sent, sent);
  // The report's box of the Not known outputs too.
  assert.equal(find(page('report'), 'data-input', 'move-unknown').attrs.disabled, '');
});

test('NEUTRAL: a form that says what the plan was made with says nothing, however it is written, and a plan taken back without its record neither', async () => {
  const f = atPlan();
  f.fee_rate = '1.5';
  f.max_fee = '20000';
  await makePlan();
  f.fee_rate = '1,5';
  f.max_fee = ' 20000 ';
  f.speed = 'normal';
  assert.deepEqual(formChanges(), []);
  assert.equal(find(page('migrate-plan'), 'data-banner', 'form-changed'), undefined);
  delete p.plan.made;
  f.fee_rate = '9';
  assert.deepEqual(formChanges(), []);
  // Nothing sent: the form is drawn live.
  assert.equal(find(page('migrate-plan'), 'data-action', 'make-personal-plan').attrs.disabled, undefined);
});

test('INVERSE: the custodian\'s plan form says the same of its own fields, the files it reads included', () => {
  Object.assign(state, { mode: 'custody', step: 'plan', planTab: 'make', error: null, busy: false, policy: null, check: null });
  for (const k of Object.keys(state.files)) delete state.files[k];
  Object.assign(state.files, { report: file('report.json', report().text), facts: file('facts.json', '{"network":"regtest"}') });
  state.form = { descriptors: 'wpkh(a)\nwpkh(b)', destination: 'wpkh(c)', fee_rate: '2', max_fee: '20000', per_cluster: false, include_small: false };
  const value = planValue();
  state.plan = { text: JSON.stringify(value), value };
  state.made = value.digest;
  state.madeWith = custodyForm();
  try {
    render();
    assert.doesNotMatch(textOf(root.kids), /The form changed after this plan was made/);
    state.form.fee_rate = '2,5';
    state.files.report = file('other.json', report(301).text);
    assert.deepEqual(custodyChanges(), ['the report', 'the fee rate']);
    render();
    assert.match(textOf(root.kids), /The form changed after this plan was made The report and the fee rate: not what the plan below was made with/);
  } finally {
    state.mode = 'personal';
  }
});

test('DERIVED: each field the plan is asked with is named when it alone changes, in the page\'s own words', async () => {
  const names = {
    destination: ['the new address', (f) => { f.destination = 'bbbbbbbb'; }],
    fee_rate: ['the fee rate', (f) => { f.fee_rate = '2.5'; }],
    max_fee: ['the most fee for one transaction', (f) => { f.max_fee = '21000'; }],
    per_cluster: ['One transaction per BIP 329 label', (f) => { f.per_cluster = true; }],
    include_small: [`Move outputs of ${SMALL} or less too`, (f) => { f.include_small = true; }],
    move_unknown: ['Also move the Not known outputs', (f) => { f.move_unknown = true; }],
    labels: ['the labels', (f) => { f.per_cluster = true; state.files['p-labels'] = file('labels.jsonl', 'two'); }],
  };
  for (const [field, [name, change]] of Object.entries(names)) {
    const f = atPlan();
    if (field === 'labels') {
      f.per_cluster = true;
      state.files['p-labels'] = file('labels.jsonl', 'one');
    }
    await makePlan();
    const asked = calls.filter(([n]) => n === 'plan').at(-1)[1];
    // The record is what the kit was asked with.
    assert.deepEqual(
      { destination: p.plan.made.destination, fee_rate: p.plan.made.fee_rate, max_fee: p.plan.made.max_fee, per_cluster: p.plan.made.per_cluster, include_small: p.plan.made.include_small, labels: p.plan.made.labels },
      { destination: WALLET.descriptors.find((d) => d.descriptor === asked.destination)?.checksum, fee_rate: asked.fee_rate, max_fee: asked.max_fee, per_cluster: asked.per_cluster, include_small: asked.include_small, labels: asked.labels },
      field,
    );
    change(f);
    assert.deepEqual(formChanges(), [name], field);
    assert.match(formChangedNote([name])[1], new RegExp(`^${name[0].toUpperCase()}`), field);
  }
});

// ---- C. Amounts -------------------------------------------------------------------------------------

// Fixed in 0.1.3: plain.js amount, used by app.js sats and by every amount of plain.js; SMALL for the
// small outputs' limit.
test('PASSING: an amount is written with a narrow no-break space between its groups of digits, on the pages too', async () => {
  assert.equal(sats(50_000), '50\u202f000 sats');
  assert.equal(sats(1_234_567), '1\u202f234\u202f567 sats');
  assert.equal(SMALL, '10\u202f000 sats');
  atPlan();
  await makePlan();
  const metrics = all(page('migrate-plan')).filter((n) => n.className === 'v').map((n) => raw([n]));
  assert.ok(metrics.includes('50\u202f000 sats'), metrics.join(' | '));
});

test('BREAKING: no amount a page or a refusal writes holds a comma or a point between its digits', async () => {
  const decimalLooking = /\d[.,]\d{3}\s*sats\b/;
  atPlan('partial');
  await makePlan();
  p.psbts = { psbts: [{ base64: 'cHNidP8=', inputs: 1, qr: null }] };
  p.finalized = { 0: { txid: 'f'.repeat(64), hex: '00', checks: 3, signatures: 1, ignored: [] } };
  p.after = { report: report(310), facts: '{}', min: 6, result: { ok: true, checks: [{ name: 'a planned output arrived, script and amount, confirmed enough', ok: true, detail: '0014bb:0: 49718 sats, 6 confirmation(s), 6 asked' }], levels: [{ level: 'EXPOSED_AT_REST', before: { outputs: 1, sats: 50_000 }, after: { outputs: 0, sats: 0 } }], deposits_on_migrated_scripts: [] }, plan: null, rows: [{ o: { script_pubkey: '0014bb', value_sats: 49_718 }, addresses: { '0014bb': 'bcrt1qnew' } }], replaced: 0, waiting: [] };
  const texts = ['report', 'migrate-plan', 'migrate-sign', 'migrate-finalize', 'migrate-after'].map((s) => raw(page(s)));
  texts.push(
    plainRefusal('plan', { message: 'no plan: transaction 0: a fee of 177500 sats is above the cap of 2000 sats' }).message,
    plainRefusal('plan', { message: 'transaction 0: an output of 1500 sats after the fee is below the dust threshold' }).message,
    plainRefusal('plan', { message: 'nothing to move: no output is exposed at rest or undetermined' }).message,
    afterCheck({ name: 'x', ok: true, detail: 'abc:0: 1234567 sats, 6 confirmation(s), 6 asked' }).detail,
    custodyDetail('transaction 0: 2000000 sats, at most 1000000'),
    keptReason('small'),
  );
  for (const t of texts) assert.doesNotMatch(t, decimalLooking, t.match(decimalLooking)?.[0]);
  assert.ok(texts.some((t) => t.includes('1\u202f234\u202f567 sats')));
});

test('NEUTRAL: amounts under a thousand, counts and block heights are written as before', () => {
  assert.equal(sats(999), '999 sats');
  assert.equal(sats(0), '0 sats');
  assert.equal(sats(null), '');
  assert.equal(count(1200, 'output'), '1,200 outputs');
  assert.equal(afterCheck({ name: 'the second report was read at a later tip', ok: true, detail: '300 then 1300' }).detail, 'Block 300, then block 1,300');
  assert.match(lockTimeNote(877_123), /their lock time is block 877,123/);
});

test('INVERSE: an amount read back without its spaces is the number written, and the custodian\'s details are written alike', () => {
  for (const n of [1, 999, 1_000, 10_000, 50_000, 999_999, 1_000_000, 2_100_000_000_000_000]) {
    assert.equal(Number(amount(n).replaceAll('\u202f', '')), n);
    assert.equal(sats(n), `${amount(n)} sats`);
  }
  assert.equal(custodyDetail('transaction 0: 2000000 sats, at most 1000000'), 'transaction 1: 2\u202f000\u202f000 sats, at most 1\u202f000\u202f000');
});

test('DERIVED: the same under every language: an amount is grouped by threes whatever the system, and every text of the small outputs\' limit writes it as sats() does', () => {
  const grouped = (n) => String(n).replace(/\B(?=(\d{3})+(?!\d))/g, '\u202f');
  for (let n = 1; n < 3e15; n = n * 7 + 3) assert.equal(amount(n), grouped(n), String(n));
  assert.equal(SMALL, sats(SMALL_SATS));
  atPlan();
  for (const t of [keptReason('small'), plainRefusal('plan', { message: 'nothing to move: no output is exposed at rest or undetermined' }).message, raw(page('migrate-plan'))]) {
    assert.ok(t.includes(SMALL), t.slice(0, 200));
    assert.ok(!t.includes('10,000'), t.slice(0, 200));
  }
});

// ---- D. The plan's lock time ----------------------------------------------------------------------------

// Fixed in 0.1.3: both plan pages show the plan's lock time (plain.js lockTimeNote; personal.js planPage,
// app.js planPage), which the audit found shown nowhere (serveur.md n° 5).
test('PASSING: the plan shows the block its transactions are locked to, and the next one they can be mined from', async () => {
  atPlan();
  await makePlan();
  const line = find(page('migrate-plan'), 'data-lock-time', '300');
  assert.ok(line);
  assert.equal(textOf([line]), 'Its transactions can be mined from block 301 on: their lock time is block 300, the chain\'s tip when the chain data was read, as wallets set it, so that a miner who mines that block again cannot take them with it.');
});

test('BREAKING: a plan without a lock time shows no lock line, whatever its context holds', () => {
  for (const lock of [0, -1, 1.5, null, undefined, 'x']) {
    assert.equal(lockTimeNote(lock), null, String(lock));
    atPlan();
    // The context as written, its lock time absent for undefined (planValue's default would put 300 there).
    const value = planValue(2);
    if (lock === undefined) delete value.context.lock_time;
    else value.context.lock_time = lock;
    p.plan = { text: JSON.stringify(value), value, freshness: 'complete history', warnings: [], addresses: { '0014bb': 'bcrt1qnew' } };
    assert.equal(all(page('migrate-plan')).filter((n) => n.attrs?.['data-lock-time'] !== undefined).length, 0, String(lock));
  }
});

test('NEUTRAL: the lock line changes nothing else of the plan: its four figures stay', async () => {
  atPlan();
  await makePlan();
  const figures = all(page('migrate-plan')).filter((n) => n.className === 'card metric').map((n) => textOf([n]).trim());
  assert.equal(figures.length, 4);
  assert.match(figures[0], /Transactions 1/);
  assert.match(figures[1], /Moving 50\u202f000 sats/);
  assert.match(figures[2], /Fees 282 sats at 2 sat\/vB/);
  assert.match(figures[3], /Kept 0 outputs that stay/);
});

test('INVERSE: the custodian\'s plan page shows the same line, from the plan file\'s context', () => {
  Object.assign(state, { mode: 'custody', step: 'plan', planTab: 'open', error: null, busy: false, made: null, madeWith: null });
  const value = planValue(2, 877_123);
  state.plan = { text: JSON.stringify(value), value };
  try {
    render();
    const line = find(root.kids, 'data-lock-time', '877123');
    assert.ok(line);
    assert.match(textOf([line]), /can be mined from block 877,124 on: their lock time is block 877,123/);
  } finally {
    state.mode = 'personal';
  }
});

test('DERIVED: the block the plan shows is the lock time its signed transactions carry, for every plan of the vectors', () => {
  const vectors = JSON.parse(readFileSync(join(KIT, 'vectors', 'migration', 'migration-vectors-1.json'), 'utf8'));
  let seen = 0;
  for (const c of vectors.cases) {
    if (!c.plan?.text) continue;
    const value = JSON.parse(c.plan.text);
    for (const done of c.finalized ?? []) {
      if (!done.hex) continue;
      // nLockTime: the last four bytes of a serialized transaction, little-endian.
      const lock = Buffer.from(done.hex.slice(-8), 'hex').readUInt32LE(0);
      assert.equal(value.context.lock_time, lock, c.id);
      assert.match(lockTimeNote(value.context.lock_time), new RegExp(`their lock time is block ${lock.toLocaleString('en-US')},`), c.id);
      seen += 1;
    }
  }
  assert.ok(seen >= 8, `${seen} transactions`);
});

// ---- E. A migration that sent a transaction is erased only by complete or by Forget it -----------------

const SERVER = { kind: 'esplora', address: 'http://127.0.0.1:3002', label: '127.0.0.1:3002', agreed: false, remote: false };
/** The window once its transaction was sent through SERVER, the check after not made yet: what it then holds. */
async function sent() {
  atPlan();
  await makePlan();
  p.source = { ...SERVER };
  p.psbts = { psbts: [{ base64: 'cHNidP8=', inputs: 1, qr: null }] };
  p.finalized = { 0: { txid: 'f'.repeat(64), hex: '00', checks: 3, signatures: 1, ignored: [] } };
  p.sent = { 0: { txid: 'f'.repeat(64), label: SERVER.label, known: null } };
  answers.after = () => checksAfter(false);
  return { plan: p.plan, facts: p.facts, report: p.report, sent: structuredClone(p.sent), wallet: p.wallet };
}
/** Reads the chain on step 2 from another server of one's own, as its button does. */
async function readOwn(address = 'http://127.0.0.1:3003') {
  p.step = 'chain';
  p.sourceTab = 'own';
  p.own = { kind: 'esplora', address };
  await find(page('chain'), 'data-action', 'read-own').on.click();
}

// Fixed in 0.1.3 (decision of 14/12): after a sending, a reading of the chain on step 2 is the check after
// (personal.js readFacts, checkAfter(given)); nothing of the migration is read anew.
test('PASSING: after a sending, the chain read again on step 2 checks the migration, and its plan, transactions sent and chain data before stay', async () => {
  const before = await sent();
  assert.equal(toKeep(), true);
  assert.ok(find(page('chain'), 'data-banner', 'chain-after-sending'));
  await readOwn();
  assert.equal(state.error, null, JSON.stringify(state.error));
  assert.equal(p.plan, before.plan);
  assert.deepEqual(p.sent, before.sent);
  assert.equal(p.facts, before.facts);
  assert.equal(p.report, before.report);
  assert.equal(p.after.facts, AFTER, 'the chain read now is the check after\'s');
  assert.equal(calls.filter(([n]) => n === 'after').at(-1)[1].before, before.report.text, 'the plan checked against the report it was made from');
  assert.equal(p.step, 'migrate-after');
  assert.equal(p.source.address, 'http://127.0.0.1:3003', 'the server read is the one the window sends through');
  assert.equal(toKeep(), true, 'not complete: still kept');
});

test('BREAKING: after a sending, nothing on the first two steps erases the migration: no other wallet or network, the gap limit clears nothing, clearFrom refuses', async () => {
  const before = await sent();
  p.step = 'wallet';
  const drawn = page('wallet');
  assert.match(textOf(drawn), /A migration waits for its check/);
  const controls = all(drawn).filter((n) => n.attrs?.['data-network'] || n.attrs?.['data-action'] === 'read-wallet');
  assert.equal(controls.length, 6);
  for (const c of controls) assert.equal(c.attrs.disabled, '', JSON.stringify(c.attrs));
  find(drawn, 'data-network', 'bitcoin').on.click();
  assert.equal(p.network, 'regtest');
  await find(drawn, 'data-action', 'read-wallet').on.click();
  assert.equal(state.error?.message, KEPT_REFUSAL);
  p.gapLimit = '40';
  find(page('chain'), 'data-input', 'gap-limit').on.change();
  for (const step of ['wallet', 'chain']) assert.throws(() => clearFrom(step), (e) => e.message === KEPT_REFUSAL, step);
  assert.deepEqual({ wallet: p.wallet, plan: p.plan, sent: p.sent, facts: p.facts, report: p.report, gapLimit: p.gapLimit }, { ...before, gapLimit: '40' });
  assert.equal(toKeep(), true);
});

test('NEUTRAL: before any sending, and once the check after says complete, a reading of the chain starts over as before', async () => {
  // Nothing sent: the plan goes with the chain data it was made from.
  atPlan();
  await makePlan();
  p.source = { ...SERVER };
  await readOwn();
  assert.deepEqual({ plan: p.plan, facts: p.facts, after: p.after, step: p.step }, { plan: null, facts: AFTER, after: null, step: 'chain' });
  // Sent, and complete: nothing is kept any more, and the reading starts over too.
  await sent();
  answers.after = () => checksAfter(true);
  await readOwn();
  assert.equal(p.after.result.ok, true);
  assert.equal(toKeep(), false);
  await readOwn();
  assert.deepEqual({ plan: p.plan, sent: p.sent, facts: p.facts, after: p.after }, { plan: null, sent: {}, facts: AFTER, after: null });
});

test('INVERSE: a facts file opened on step 2 after a sending is the chain read after, step 7\'s own card; and Forget it, the other way out, erases at once', async () => {
  const before = await sent();
  p.step = 'chain';
  p.sourceTab = 'file';
  find(page('chain'), 'data-open', 'p-facts-after').on.click();
  const input = body.kids.at(-1);
  assert.equal(input.attrs['data-file'], 'p-facts-after');
  input.files = [{ name: 'after.json', text: async () => AFTER }];
  await input.on.change();
  assert.equal(state.error, null, JSON.stringify(state.error));
  assert.equal(p.after.facts, AFTER);
  assert.equal(state.files['p-facts'], undefined, 'the card of the chain data before is not taken');
  assert.deepEqual({ plan: p.plan, sent: p.sent, facts: p.facts, step: p.step }, { plan: before.plan, sent: before.sent, facts: before.facts, step: 'migrate-after' });
  assert.match(textOf(page('migrate-after')), /Not complete yet A planned output has not arrived/, 'step 7 shows the check made from that file');
  // Forget it, on the wallet step's banner: the migration is gone at once.
  p.step = 'wallet';
  find(page('wallet'), 'data-action', 'forget-migration').on.click();
  assert.deepEqual({ plan: p.plan, sent: p.sent, earlier: p.earlier, kept: toKeep() }, { plan: null, sent: {}, earlier: [], kept: false });
});

test('DERIVED: what the window keeps on this computer follows the server last read and the gap limit, and keeps the plan, the transactions sent and the chain data before', async () => {
  const store = new Map();
  globalThis.window = { localStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) } };
  try {
    const before = await sent();
    render();
    const first = JSON.parse(store.get('bmk-window-migration'));
    assert.equal(first.source.address, SERVER.address);
    p.gapLimit = '30';
    await readOwn('http://127.0.0.1:3004');
    const kept = JSON.parse(store.get('bmk-window-migration'));
    assert.deepEqual(
      { server: kept.source.address, gapLimit: kept.gapLimit, plan: kept.plan.text, sent: kept.sent, facts: kept.facts, report: kept.report },
      { server: 'http://127.0.0.1:3004', gapLimit: '30', plan: before.plan.text, sent: before.sent, facts: before.facts, report: before.report.text },
    );
    assert.equal(calls.filter(([n]) => n === 'facts').at(-1)[1].gap_limit, 30, 'the reading asked with the gap limit set');
  } finally {
    delete globalThis.window;
  }
});

// ---- F. A key the window refuses as a secret leaves nothing in the field or the files -------------------

test('DERIVED: a BIP 38 key or an extended private key cut by a line break, refused as a secret by the window\'s command, leaves nothing in the field or the files', async () => {
  // The window's command's refusal, as desktop/src-tauri/tests/fix3_suite_keys.rs holds it: kind and fixed words.
  const refusal = { kind: 'secret', message: 'The pasted text was not read: it contains private key material; only public data are accepted, nothing was parsed, and the text is not repeated here. Nothing of it was kept.' };
  const answered = answers.wallet;
  answers.wallet = () => { throw refusal; };
  try {
    // Of their form only: the page never reads a key itself, the window's command does.
    for (const text of [`6PR${'f'.repeat(55)}`, `xprv9s21ZrQH143K${'g'.repeat(50)}\n${'h'.repeat(45)}`]) {
      atPlan();
      p.step = 'wallet';
      p.text = text;
      state.files['wallet-file-0'] = file('keys.txt', text);
      await find(page('wallet'), 'data-action', 'read-wallet').on.click();
      assert.equal(state.error?.kind, 'secret');
      assert.equal(p.text, '', 'the field emptied');
      assert.deepEqual(Object.keys(state.files), [], 'the files emptied');
      const shown = raw(page('wallet'));
      for (const piece of text.split('\n')) assert.ok(!shown.includes(piece.slice(0, 12)), 'nothing of it shown again');
    }
  } finally {
    answers.wallet = answered;
  }
});
