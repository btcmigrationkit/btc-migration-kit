// Holes the main network matrix's M2 found in the window (runs/m2-window/README.md, decisions of 14/12),
// in node, without a browser nor the kit, five families for each:
//
//   A (n° 9)  One transaction per BIP 329 label ticked without labels open: the plan is refused, in the
//             person's form and in the custodian's (labels are not kept when the window closes);
//   B (n° 10) the rest of a plan that never left is planned again at any rate ("Plan what was not sent");
//             Raise the fee replaces what was sent, names only those txids, and refuses a rate that is not
//             above the one it was sent at;
//   C (n° 6)  the new addresses said in the plural when the plan pays several, the small outputs' own new
//             address and fee said, and the fee's share of what moves from a tenth;
//   D (n° 7, 12) a migration taken back after the window closed: step 6 shows what was sent, without
//             answers to give, and the steps before the check after are done, Sign included;
//   E (n° 8)  the inputs a signer finalized itself said once, the warning kept for what was left out, in
//             the person's window and the custodian's;
//   F (n° 11) step 7 offers another server when its check cannot read: step 2's choice and agreement,
//             the check read from it, and the migration kept keeps it.
//
// The kit's answers are written here as the kit gives them. A small document stands for the browser's,
// its listeners kept so that a click can be made; a small storage stands for the web view's.
//
//   node --test desktop/dev/fix3-m2.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { render, short, state } from '../ui/app.js';
import {
  NO_LABELS, PERSONAL_PAGES, PUBLIC_SERVERS, belowFloor, checkElsewhere, form, makePlan, p, personalDone, raiseFee, resumeKept,
} from '../ui/personal.js';
import { ignoredNotes } from '../ui/plain.js';

// ---- A small document, and the web view's storage ---------------------------------------------------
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
globalThis.document = { createElement: (t) => new Element0(t), createElementNS: (_, t) => new Element0(t), createTextNode: (s) => new Text0(s), getElementById: () => root, body: new Element0('body') };
const store = new Map();
globalThis.window = { localStorage: { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, String(v)), removeItem: (k) => store.delete(k) } };
const all = (nodes) => nodes.flat(Infinity).filter(Boolean).flatMap((n) => [n, ...(n.kids ? all(n.kids) : [])]);
const textOf = (nodes) => nodes.flat(Infinity).filter(Boolean).map((n) => n.textContent).join(' ').replace(/[ \t\n]+/g, ' ');
const find = (nodes, attr, value) => all(nodes).find((n) => n.attrs?.[attr] === value);
const page = (step) => PERSONAL_PAGES[step]();

// ---- The kit, as it answers ------------------------------------------------------------------------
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
const asked = (name) => calls.filter(([n]) => n === name);

const WALLET = {
  network: 'bitcoin',
  descriptors: [
    { descriptor: 'tr([fa0f807e/86h/0h/0h]xpubA/0/*)#aaaaaaaa', checksum: 'aaaaaaaa', type: 'tr', path: 'receive', ranged: true, destination: false },
    { descriptor: 'wpkh([fa0f807e/84h/0h/1h]xpubB/0/*)#bbbbbbbb', checksum: 'bbbbbbbb', type: 'wpkh', path: 'receive', ranged: true, destination: true },
  ],
  notes: [],
};
const BLOCKSTREAM = { kind: 'esplora', address: 'https://blockstream.info/api', label: 'blockstream.info', agreed: true, remote: true };
const MEMPOOL = 'https://mempool.space/api';
/** A Taproot output of the wallet, its key visible: `i` tells it apart. */
const coin = (i, sats = 500) => ({ outpoint: `${i.toString(16).padStart(64, '0')}:${i}`, script_pubkey: `5120${i.toString(16).padStart(64, '0')}`, address: `bc1pold${i}`, value_sats: sats, level: 'EXPOSED_AT_REST', action: 'MIGRATE', source: { input: 0 } });
const COINS = [coin(1), coin(2)];
/** A report of `outputs`, read at `tip` through a server (a partial history). */
function report(outputs, tip = 980078) {
  const of = (lvl) => outputs.filter((o) => o.level === lvl);
  const lv = (lvl, action) => ({ outputs: of(lvl).length, value_sats: of(lvl).reduce((m, o) => m + o.value_sats, 0), action });
  const value = {
    facts: { tip: { height: tip, hash: '00'.repeat(32) }, history: 'partial', source: 'Read through a server.' },
    summary: {
      total: { outputs: outputs.length, value_sats: outputs.reduce((m, o) => m + o.value_sats, 0) },
      by_level: { EXPOSED_AT_REST: lv('EXPOSED_AT_REST', 'MIGRATE'), UNDETERMINED: lv('UNDETERMINED', 'MIGRATE'), EXPOSED_ON_SPEND: lv('EXPOSED_ON_SPEND', 'SWEEP_WHEN_SPENDING'), NOT_EXPOSED: lv('NOT_EXPOSED', 'NONE') },
    },
    outputs,
    warnings: [],
  };
  return { text: JSON.stringify(value), value };
}
/** A plan at `rate`: each transaction [its coins, its new addresses' indexes and amounts, its fee]. */
function plan(txs, rate = 1.5, digest = 'd') {
  const value = {
    format: 'migration-plan/1',
    digest: digest.repeat(64),
    context: { network: 'bitcoin', fee_rate_sat_vb: rate, max_fee_sats: 1500, lock_time: 980078, first_fresh_index: 0, destination: 'wpkh([fa0f807e/84h/0h/1h]xpubB/0/*)#bbbbbbbb' },
    transactions: txs.map(([coins, outs, fee], n) => ({
      txid: String(n + 1).repeat(64),
      inputs: coins.map((c) => ({ outpoint: c.outpoint, script_pubkey: c.script_pubkey, value_sats: c.value_sats })),
      outputs: outs.map(([index, sats]) => ({ script_pubkey: `0014${index.toString(16).padStart(40, '0')}`, value_sats: sats, index })),
      fee_sats: fee,
      vsize_max: 200,
    })),
    kept: [],
    warnings: [],
  };
  const addresses = Object.fromEntries(value.transactions.flatMap((t) => t.outputs.map((o) => [o.script_pubkey, `bc1qnew${o.index}`])));
  return { text: JSON.stringify(value), value, freshness: 'server index, partial history, accepted by the user', warnings: [], addresses };
}
const ONE_TX = plan([[[coin(1)], [[0, 400]], 100]], 1.5, 'e');
const TWO_TX = plan([[[coin(1)], [[0, 400]], 100], [[coin(2)], [[1, 400]], 100]]);
const REST_TX = plan([[[coin(2)], [[1, 480]], 20]], 0.1, 'f');
const TXID_A = 'a'.repeat(64);
const TXID_B = 'b'.repeat(64);
const SENT_A = { txid: TXID_A, label: 'blockstream.info', known: null };
const FINAL_A = { txid: TXID_A, hex: '00', checks: 40, signatures: 1, ignored: [] };
const LABELS = `${JSON.stringify({ type: 'addr', ref: 'bc1pold1', label: 'first' })}\n${JSON.stringify({ type: 'addr', ref: 'bc1pold2', label: 'second' })}\n`;
answers.addresses = (params) => params.scripts.map((s, i) => `bc1qnew${i}`);
const planned = (pl) => () => ({ plan: pl.text, freshness: pl.freshness, warnings: [] });

/** A check after that is not complete, with `waiting`: [{ txids, rates }] for each transaction not arrived. */
function checked(waiting) {
  return {
    report: report([coin(2)], 980090), facts: '{"after":1}', min: 6,
    result: { ok: false, checks: [{ name: 'a planned output arrived, script and amount, confirmed enough', ok: false, detail: 'not arrived' }], levels: [], deposits_on_migrated_scripts: [] },
    plan: null, rows: [], replaced: 0, waiting,
  };
}
/** The window of a person's migration on Bitcoin read through blockstream.info, at its plan; `extra` set after. */
function at(extra = {}) {
  Object.assign(p, {
    step: 'migrate-plan', network: 'bitcoin', text: '', sourceTab: 'public', server: 0, own: { kind: 'esplora', address: '' }, remoteRefused: false,
    gapLimit: '20', minConf: '6', fees: null, form: null, plan: null, earlier: [], raising: null, reading: null, psbts: null, answers: {}, pasted: {},
    finalized: {}, sent: {}, confirm: null, after: null, signer: 'bitcoin-core', summary: null,
    wallet: WALLET, facts: '{"facts":1}', report: report(COINS), source: { ...BLOCKSTREAM },
  }, extra);
  for (const k of Object.keys(state.files)) delete state.files[k];
  Object.assign(state, { mode: 'personal', error: null, busy: false, notice: null });
  calls.length = 0;
  store.clear();
  const f = form();
  Object.assign(f, { fee_rate: '1.5', max_fee: '1500', include_small: true });
  return f;
}
/** The migration as the window keeps it (personal.js keptText), from the state as it stands. */
function keepAs() {
  store.set('bmk-window-migration', JSON.stringify({
    format: 'bmk-window-migration/1', saved: '2026-12-14T08:00:00.000Z', network: p.network, wallet: p.wallet, gapLimit: p.gapLimit, source: p.source,
    fees: p.fees, facts: p.facts, report: p.report.text, form: p.form, signer: p.signer, minConf: p.minConf,
    plan: { text: p.plan.text, freshness: p.plan.freshness, warnings: [], addresses: p.plan.addresses }, earlier: [],
    finalized: Object.fromEntries(Object.keys(p.sent).map((n) => [n, p.finalized[n] ?? null])), sent: p.sent,
  }));
}
/** The window closed and opened again: nothing in memory, the files gone, the migration taken back. */
function reopen() {
  for (const k of Object.keys(state.files)) delete state.files[k];
  Object.assign(p, { plan: null, sent: {}, finalized: {}, form: null, psbts: null, answers: {}, after: null, earlier: [], raising: null });
  assert.equal(resumeKept(), true, 'the migration is taken back');
}

// ---- A. n° 9: One transaction per BIP 329 label needs the labels ------------------------------------

test('BREAKING: n° 9, One transaction per BIP 329 label ticked without labels open refuses the plan in a sentence, and the kit is not asked', async () => {
  const f = at();
  f.per_cluster = true;
  await assert.rejects(makePlan(), (e) => e.message === NO_LABELS);
  assert.equal(asked('plan').length, 0);
  assert.equal(NO_LABELS, "One transaction per BIP 329 label is ticked, but no labels are open: open your wallet's labels, or untick it. Without labels, each address would be its own transaction.");
});

test('PASSING: n° 9, with the labels open, the plan is made one transaction per label, the labels given to the kit', async () => {
  const f = at();
  f.per_cluster = true;
  state.files['p-labels'] = { name: 'labels.jsonl', text: LABELS };
  answers.plan = planned(TWO_TX);
  await makePlan();
  const [, params] = asked('plan').at(-1);
  assert.deepEqual({ per_cluster: params.per_cluster, labels: params.labels }, { per_cluster: true, labels: LABELS });
  assert.equal(p.plan.value.transactions.length, 2);
});

test('NEUTRAL: n° 9, the box unticked, no labels are needed and none are given', async () => {
  at();
  answers.plan = planned(ONE_TX);
  await makePlan();
  const [, params] = asked('plan').at(-1);
  assert.deepEqual({ per_cluster: params.per_cluster, labels: params.labels }, { per_cluster: false, labels: null });
});

test('INVERSE: n° 9, the custodian\'s plan form opens its labels when the box is ticked, and refuses without them in the same sentence', async () => {
  at();
  Object.assign(state, { mode: 'custody', step: 'plan', planTab: 'make', plan: null, policy: null, check: null, made: null });
  state.form = { descriptors: 'tr([fa0f807e/86h/0h/0h]xpubA/0/*)', destination: 'wpkh([fa0f807e/84h/0h/1h]xpubB/0/*)', fee_rate: '1.5', max_fee: '1500', per_cluster: true, include_small: true };
  state.files.report = { name: 'report.json', text: report(COINS).text };
  state.files.facts = { name: 'facts.json', text: '{"network":"bitcoin"}' };
  render();
  assert.ok(find([root], 'data-card', 'labels'), 'the labels card, the box ticked');
  await find([root], 'data-action', 'make-plan').on.click();
  assert.equal(state.error?.message, NO_LABELS);
  assert.equal(asked('plan').length, 0);
  state.form.per_cluster = false;
  state.error = null;
  render();
  assert.equal(find([root], 'data-card', 'labels'), undefined, 'unticked, no labels card');
  state.mode = 'personal';
});

test('DERIVED: n° 9, taken back after the window closed, the box stays ticked and the labels do not come back: the plan made again is refused until they are open', async () => {
  const f = at({ plan: TWO_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A } });
  f.per_cluster = true;
  state.files['p-labels'] = { name: 'labels.jsonl', text: LABELS };
  keepAs();
  reopen();
  assert.equal(p.form.per_cluster, true, 'the box stays ticked');
  assert.equal(state.files['p-labels'], undefined, 'the labels are not kept: they are not public data');
  p.after = checked([{ txids: [], rates: [] }]);
  await raiseFee();
  const card = find(page('migrate-plan'), 'data-card', 'p-labels');
  assert.ok(card && !/loaded/.test(card.className), 'the labels card, empty');
  await assert.rejects(makePlan(), (e) => e.message === NO_LABELS);
  state.files['p-labels'] = { name: 'labels.jsonl', text: LABELS };
  answers.plan = planned(REST_TX);
  await makePlan();
  assert.equal(asked('plan').at(-1)[1].labels, LABELS);
});

// ---- B. n° 10: the rest of a plan, and the replacement of what was sent ------------------------------

test('PASSING: n° 10, when nothing of what waits was sent, step 7 offers Plan what was not sent, and the plan is made again at any rate, without a floor and without replacing', async () => {
  at({ plan: TWO_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A }, step: 'migrate-after' });
  p.after = checked([{ txids: [], rates: [] }]);
  const drawn = page('migrate-after');
  const rest = find(drawn, 'data-action', 'plan-rest-after');
  assert.ok(rest);
  assert.match(textOf([rest]), /Plan what was not sent/);
  assert.equal(find(drawn, 'data-action', 'raise-fee-after'), undefined);
  assert.match(textOf(drawn), /A planned transaction was not sent: its coins have not moved/);
  await rest.on.click();
  assert.equal(p.step, 'migrate-plan');
  assert.deepEqual({ mode: p.raising.mode, floor: p.raising.floor, to: p.raising.to }, { mode: 'rest', floor: null, to: null });
  assert.equal(form().fee_rate, '1.5', 'the rate as it was: any rate can be typed');
  const shown = textOf(page('migrate-plan'));
  assert.match(shown, /Planning what was not sent/);
  assert.doesNotMatch(shown, /Raising the fee|replaces the one waiting/);
  form().fee_rate = '0,1';
  answers.plan = planned(REST_TX);
  await makePlan();
  assert.equal(asked('plan').at(-1)[1].fee_rate, 0.1);
});

test('BREAKING: n° 10, a replacement refuses a rate that is not above the one the waiting transaction was sent at, and the kit is not asked', async () => {
  at({ plan: TWO_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A } });
  p.after = checked([{ txids: [TXID_A], rates: [1.5] }]);
  await raiseFee();
  assert.deepEqual({ mode: p.raising.mode, floor: p.raising.floor, to: p.raising.to }, { mode: 'replace', floor: 1.5, to: 2.5 });
  assert.equal(form().fee_rate, '2.5');
  for (const typed of ['1,5', '1.5', '0,1', '1']) {
    form().fee_rate = typed;
    calls.length = 0;
    await assert.rejects(makePlan(), (e) => e.message === belowFloor(1.5, 2.5), typed);
    assert.equal(asked('plan').length, 0, typed);
  }
  assert.equal(belowFloor(1.5, 2.5), 'This plan replaces a transaction sent at 1.5 sat/vB: a replacement pays more, so give a rate above 1.5 sat/vB, such as 2.5.');
});

test('NEUTRAL: n° 10, a replacement keeps its banner and its proposed rate: Raising the fee, the txid sent named, the floor said, a rate above it taken', async () => {
  at({ plan: TWO_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A } });
  p.after = checked([{ txids: [TXID_A], rates: [1.5] }]);
  await raiseFee();
  const shown = textOf(page('migrate-plan'));
  assert.match(shown, /Raising the fee: 1\.5 to 2\.5 sat\/vB/);
  assert.ok(shown.includes(`replaces the one waiting (${short(TXID_A, 6)})`), shown);
  assert.match(shown, /its rate is above 1\.5 sat\/vB/);
  form().fee_rate = '1,6';
  answers.plan = planned(REST_TX);
  await makePlan();
  assert.equal(asked('plan').at(-1)[1].fee_rate, 1.6);
});

test('INVERSE: n° 10, read from a facts file, where the window sent nothing and cannot know what was sent elsewhere, what waits is still raised, its floor the plan\'s rate', async () => {
  at({ plan: TWO_TX, source: { kind: 'file', label: null }, step: 'migrate-after' });
  p.after = checked([{ txids: [], rates: [] }]);
  const drawn = page('migrate-after');
  assert.ok(find(drawn, 'data-action', 'raise-fee-after'));
  assert.equal(find(drawn, 'data-action', 'plan-rest-after'), undefined);
  await raiseFee();
  assert.deepEqual({ mode: p.raising.mode, floor: p.raising.floor, to: p.raising.to }, { mode: 'replace', floor: 1.5, to: 2.5 });
});

test('DERIVED: n° 10, a plan of which some was sent is a replacement: only the txids sent are named, and the floor is the highest rate they were sent at', async () => {
  at({ plan: TWO_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A }, step: 'migrate-after' });
  p.after = checked([{ txids: [TXID_A], rates: [0.1] }, { txids: [], rates: [] }, { txids: [TXID_B], rates: [0.5] }]);
  assert.ok(find(page('migrate-after'), 'data-action', 'raise-fee-after'), 'step 7 raises the fee');
  await raiseFee();
  assert.deepEqual({ mode: p.raising.mode, floor: p.raising.floor, to: p.raising.to, txids: p.raising.txids }, { mode: 'replace', floor: 0.5, to: 1.5, txids: [TXID_A, TXID_B] });
  assert.match(textOf(page('migrate-plan')), /Raising the fee: 0\.5 to 1\.5 sat\/vB/);
});

// ---- C. n° 6: the new addresses, the small outputs, the fee's share ----------------------------------

test('PASSING: n° 6, a plan paying several new addresses says them in the plural, before it is made and after', async () => {
  at();
  const before = textOf(page('migrate-plan'));
  assert.match(before, /Send to new addresses of/);
  assert.match(before, /The new addresses are checked by blockstream\.info's index They are past the last address their chain used/);
  answers.plan = planned(TWO_TX);
  await makePlan();
  assert.match(textOf(page('migrate-plan')), /The new addresses are new as far as blockstream\.info knows/);
});

test('NEUTRAL: n° 6, a plan paying one new address keeps the singular', async () => {
  at({ report: report([coin(1)]) });
  const before = textOf(page('migrate-plan'));
  assert.match(before, /Send to a new address of/);
  assert.match(before, /The new address is checked by blockstream\.info's index/);
  answers.plan = planned(ONE_TX);
  await makePlan();
  const after = textOf(page('migrate-plan'));
  assert.match(after, /The new address is new as far as blockstream\.info knows/);
  assert.doesNotMatch(after, /new addresses/);
});

test('DERIVED: n° 6, the fee\'s share of what moves is said from a tenth, the amounts written as the window writes them', () => {
  at();
  // Eleven coins of 500 sats, 1,481 sats of fee: 27 %.
  const eleven = Array.from({ length: 11 }, (_, i) => coin(i + 1));
  p.plan = plan([[eleven, eleven.map((_, i) => [i, 294]), 1481]]);
  const drawn = page('migrate-plan');
  assert.ok(find(drawn, 'data-fee-share', '27'));
  assert.ok(textOf(drawn).includes('The fee is 27% of the 5 500 sats that move 1 481 sats of fee in all'), textOf(drawn).slice(0, 400));
  // A tenth exactly: said.
  p.plan = plan([[[coin(1), coin(2)], [[0, 450], [1, 50]], 100]]);
  assert.ok(find(page('migrate-plan'), 'data-fee-share', '10'));
});

test('BREAKING: n° 6, under a tenth the fee\'s share is not said, not even rounded up to it', () => {
  at();
  p.plan = plan([[[coin(1, 5000)], [[0, 4501]], 499]]);
  const drawn = page('migrate-plan');
  assert.equal(all(drawn).some((n) => n.attrs?.['data-fee-share'] != null), false);
  assert.doesNotMatch(textOf(drawn), /The fee is \d+% of/);
});

test('INVERSE: n° 6, the box of the small outputs says that each keeps a new address of its own, its first sat yours, and pays its own fee', () => {
  at();
  p.step = 'report';
  const box = find(page('report'), 'data-small-each', '');
  assert.ok(box);
  assert.equal(textOf([box]), 'Moved, each goes to a new address of its own, so that its first sat, where an inscription sits, stays yours; and each pays the fee of its own input and of its own new address.');
});

// ---- D. n° 7 and 12: a migration taken back after the window closed ----------------------------------

test('PASSING: n° 7, taken back after the window closed, step 6 shows the transaction sent, without answers to give nor a Finalize button above it', () => {
  at({ plan: ONE_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A } });
  keepAs();
  reopen();
  const card = find(page('migrate-finalize'), 'data-p-tx', '0');
  const said = textOf([card]);
  assert.doesNotMatch(said, /0 answers|Add the signer's answer in step 5/);
  assert.equal(find([card], 'data-action', 'p-finalize-0'), undefined);
  assert.match(said, /Finalized and held to the plan/);
  assert.match(said, /Sent through blockstream\.info/);
});

test('DERIVED: n° 12, taken back, every step before the check after is done, Sign included, and the check after is not', () => {
  at({ plan: ONE_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A } });
  keepAs();
  reopen();
  assert.equal(p.psbts, null, 'the PSBTs are not kept');
  for (const step of ['wallet', 'chain', 'report', 'migrate-plan', 'migrate-sign', 'migrate-finalize']) assert.equal(personalDone(step), true, step);
  assert.equal(personalDone('migrate-after'), false);
});

test('NEUTRAL: n° 7, a transaction of the same plan that was not sent still asks for its answer', () => {
  at({ plan: TWO_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A } });
  const card = find(page('migrate-finalize'), 'data-p-tx', '1');
  assert.match(textOf([card]), /0 answers/);
  assert.match(textOf([card]), /Add the signer's answer in step 5/);
  assert.ok(find([card], 'data-action', 'p-finalize-1'));
});

test('INVERSE: n° 7, in the window that sent it too, a transaction sent shows no Finalize button and no answer count', () => {
  at({ plan: ONE_TX, psbts: { psbts: [{ base64: 'cHNidP8=', inputs: 1, qr: null }] }, answers: { 0: [{ name: 'signed.psbt', text: 'x' }] }, finalized: { 0: FINAL_A }, sent: { 0: SENT_A } });
  const card = find(page('migrate-finalize'), 'data-p-tx', '0');
  assert.equal(find([card], 'data-action', 'p-finalize-0'), undefined);
  assert.doesNotMatch(textOf([card]), /\d+ answers?\b/);
});

test('BREAKING: n° 12, a plan made again after a raise is not signed until its PSBTs are prepared', async () => {
  at({ plan: ONE_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A } });
  p.after = checked([{ txids: [TXID_A], rates: [1.5] }]);
  await raiseFee();
  answers.plan = planned(REST_TX);
  await makePlan();
  assert.deepEqual({ sign: personalDone('migrate-sign'), finalize: personalDone('migrate-finalize') }, { sign: false, finalize: false });
});

// ---- E. n° 8: the inputs a signer finalized itself -----------------------------------------------------

const finalizedBy = (answer, input) => `answer ${answer}, input ${input}: finalized by the signer: its signatures taken out and checked like the others, its final scriptSig and witness rebuilt here`;

test('PASSING: n° 8, eleven inputs the signer finalized itself are said in one line, and no warning', () => {
  const lines = Array.from({ length: 11 }, (_, i) => finalizedBy(0, i));
  const notes = ignoredNotes(lines);
  assert.deepEqual(notes, { finalized: 'The signer finalized 11 inputs itself: their signatures were taken out and checked, and the final scriptSig and witness rebuilt here.', rest: [] });
  at({ plan: ONE_TX, sent: { 0: SENT_A }, finalized: { 0: { ...FINAL_A, ignored: lines } } });
  const card = find(page('migrate-finalize'), 'data-p-tx', '0');
  assert.equal(textOf([find([card], 'data-finalized-by-signer', '')]), notes.finalized);
  assert.doesNotMatch(textOf([card]), /Ignored from the answer/);
});

test('BREAKING: n° 8, what is really left out stays a warning: a signature of a key the script does not use', () => {
  const foreign = 'answer 0, input 1: a signature of a key the script does not use, left out';
  const lines = [finalizedBy(0, 0), finalizedBy(0, 1), foreign];
  assert.deepEqual(ignoredNotes(lines).rest, [foreign]);
  at({ plan: ONE_TX, sent: { 0: SENT_A }, finalized: { 0: { ...FINAL_A, ignored: lines } } });
  const said = textOf([find(page('migrate-finalize'), 'data-p-tx', '0')]);
  assert.ok(said.includes(`Ignored from the answer ${foreign}`), said);
  assert.match(said, /The signer finalized 2 inputs itself/);
});

test('NEUTRAL: n° 8, nothing set aside, nothing said', () => {
  assert.deepEqual(ignoredNotes([]), { finalized: null, rest: [] });
  at({ plan: ONE_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A } });
  const card = find(page('migrate-finalize'), 'data-p-tx', '0');
  assert.equal(find([card], 'data-finalized-by-signer', ''), undefined);
  assert.doesNotMatch(textOf([card]), /Ignored from the answer/);
});

test('INVERSE: n° 8, the custodian\'s finalize step says them the same way', () => {
  at();
  Object.assign(state, {
    mode: 'custody', step: 'finalize', policy: null, plan: { text: ONE_TX.text, value: ONE_TX.value }, psbts: { psbts: [{ base64: 'cHNidP8=' }] },
    answers: { 0: [{ name: 'signed.psbt', text: 'x' }] }, finalized: { 0: { ...FINAL_A, ignored: [finalizedBy(0, 0), finalizedBy(1, 0)] } },
  });
  render();
  assert.equal(textOf([find([root], 'data-finalized-by-signer', '')]), 'The signers finalized 1 input themselves: their signatures were taken out and checked, and the final scriptSig and witness rebuilt here.');
  assert.doesNotMatch(textOf([root]), /Ignored from the answers/);
  Object.assign(state, { mode: 'personal', plan: null, psbts: null, answers: {}, finalized: {} });
});

test('DERIVED: n° 8, inputs are counted once across the answers, one input said in the singular', () => {
  assert.equal(ignoredNotes([finalizedBy(0, 0), finalizedBy(1, 0), finalizedBy(0, 1), finalizedBy(1, 1)]).finalized, 'The signers finalized 2 inputs themselves: their signatures were taken out and checked, and the final scriptSig and witness rebuilt here.');
  assert.equal(ignoredNotes([finalizedBy(0, 3)]).finalized, 'The signer finalized 1 input itself: its signature was taken out and checked, and the final scriptSig and witness rebuilt here.');
});

// ---- F. n° 11: another server for the check after -------------------------------------------------------

test('PASSING: n° 11, a check after that could not read offers Choose another server, which opens step 2 on the next server, with what it would see', () => {
  at({ plan: ONE_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A }, step: 'migrate-after' });
  state.error = { kind: 'busy', message: 'blockstream.info answered with an error (HTTP 429): it is busy. Try again in a minute, or choose another server.' };
  const other = find(page('migrate-after'), 'data-action', 'other-server');
  assert.ok(other);
  other.on.click();
  assert.deepEqual({ step: p.step, tab: p.sourceTab, server: p.server, error: state.error }, { step: 'chain', tab: 'public', server: 0, error: null });
  const chain = textOf(page('chain'));
  assert.match(chain, /mempool\.space will see the addresses of this wallet/);
  assert.match(chain, /A reading here is the check after/);
});

test('BREAKING: n° 11, a server\'s refusal of the check offers another server too, where it offered nothing', () => {
  at({ plan: ONE_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A }, step: 'migrate-after' });
  state.error = { kind: 'source', message: 'blockstream.info answered with an error (HTTP 404): the chain was not read. Try again later, or choose another server.' };
  const other = find(page('migrate-after'), 'data-action', 'other-server');
  assert.ok(other);
  other.on.click();
  assert.equal(p.step, 'chain');
});

test('NEUTRAL: n° 11, a check read from a facts file offers no other server', () => {
  at({ plan: ONE_TX, source: { kind: 'file', label: null }, step: 'migrate-after' });
  state.error = { kind: 'busy', message: 'busy' };
  assert.equal(find(page('migrate-after'), 'data-action', 'other-server'), undefined);
});

test('INVERSE: n° 11, read from the server agreed to on step 2, the check after is made from it, and the migration kept keeps it', async () => {
  at({ plan: ONE_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A }, step: 'migrate-after' });
  state.error = { kind: 'busy', message: 'busy' };
  find(page('migrate-after'), 'data-action', 'other-server').on.click();
  answers.facts = () => ({ facts: '{"after":2}', summary: 'read', remote: true });
  answers.fees = () => { throw { kind: 'busy', message: 'no estimates now' }; };
  answers.scan = () => ({ report: report([], 980095).text });
  answers.after = () => ({
    ok: false,
    checks: [
      { name: 'the second report was read at a later tip', ok: true, detail: '980078 then 980095' },
      { name: 'a spent output is gone', ok: false, detail: coin(1).outpoint },
      { name: 'a planned output arrived, script and amount, confirmed enough', ok: false, detail: 'not yet' },
    ],
    levels: [], deposits_on_migrated_scripts: [],
  });
  await find(page('chain'), 'data-action', 'read-public').on.click();
  assert.equal(state.error, null, JSON.stringify(state.error));
  assert.equal(asked('facts').at(-1)[1].source.address, MEMPOOL);
  assert.equal(asked('facts').at(-1)[1].allow_remote, true, 'agreed to on step 2');
  assert.deepEqual({ server: p.source.address, step: p.step, checked: Boolean(p.after) }, { server: MEMPOOL, step: 'migrate-after', checked: true });
  assert.equal(JSON.parse(store.get('bmk-window-migration')).source.address, MEMPOOL, 'the migration kept keeps the new server');
});

test('DERIVED: n° 11, the server proposed is never the one that failed; with a single public server, or none, the own-server tab', () => {
  const proposal = (network, address) => {
    at({ network, source: { kind: 'esplora', address, label: address, agreed: true }, plan: ONE_TX, sent: { 0: SENT_A }, finalized: { 0: FINAL_A } });
    checkElsewhere();
    return [p.sourceTab, p.sourceTab === 'public' ? PUBLIC_SERVERS[network][p.server][1] : p.own.address];
  };
  for (const [, url] of PUBLIC_SERVERS.bitcoin) {
    const [tab, next] = proposal('bitcoin', url);
    assert.equal(tab, 'public');
    assert.notEqual(next, url);
  }
  assert.deepEqual(proposal('testnet4', PUBLIC_SERVERS.testnet4[0][1]), ['own', '']);
  assert.deepEqual(proposal('bitcoin', 'http://127.0.0.1:3002'), ['public', PUBLIC_SERVERS.bitcoin[0][1]]);
  assert.deepEqual(proposal('regtest', 'http://127.0.0.1:3002'), ['own', '']);
});
