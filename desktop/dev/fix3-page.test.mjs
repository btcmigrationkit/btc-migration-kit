// Fixes of the third audit, the window's page in node, without a browser nor the kit: the check after
// held to the versions of a plan (fenetre.md n° 4), one call at a time (n° 6), and the confirmations
// the last screen names (n° 7). The kit's answers are written here as the kit gives them (bmk-plan's
// after.rs: the tip, then each input and each output of each transaction, then the kept outputs); a
// small document stands for the browser's, as in fix-window.test.mjs.
//
//   node --test desktop/dev/fix3-page.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { run, state } from '../ui/app.js';
import { PERSONAL_PAGES, holdVersions, p } from '../ui/personal.js';

// ---- A small document ------------------------------------------------------------------------------
class Node0 {
  get textContent() { return ''; }
}
class Text0 extends Node0 {
  constructor(t) { super(); this.t = t; }
  get textContent() { return this.t; }
}
class Element0 extends Node0 {
  constructor(tag) { super(); this.tag = tag; this.kids = []; this.attrs = {}; this.className = ''; }
  append(...kids) { for (const k of kids) this.kids.push(k instanceof Node0 ? k : new Text0(String(k))); }
  replaceChildren(...kids) { this.kids = []; this.append(...kids); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return this.attrs[k] ?? null; }
  addEventListener() {}
  remove() {}
  get textContent() { return this.kids.map((k) => k.textContent).join(' '); }
}
globalThis.Node = Node0;
const root = Object.assign(new Element0('div'), { querySelector: () => null, classList: { add() {}, remove() {} } });
globalThis.document = { createElement: (t) => new Element0(t), createElementNS: (_, t) => new Element0(t), createTextNode: (s) => new Text0(s), getElementById: () => root };
const all = (nodes) => nodes.flat(Infinity).filter(Boolean).flatMap((n) => [n, ...(n.kids ? all(n.kids) : [])]);
const textOf = (nodes) => nodes.flat(Infinity).filter(Boolean).map((n) => n.textContent).join(' ').replace(/\s+/g, ' ');

// ---- The kit's check after, as it answers it ---------------------------------------------------------
const TIP = 'the second report was read at a later tip';
const GONE = 'a spent output is gone';
const ARRIVED = 'a planned output arrived, script and amount, confirmed enough';
const KEPT = 'a kept output did not move and kept its level';
const check = (name, ok, detail) => ({ name, ok, detail });
const tx = (outpoint, script, sats) => ({ inputs: [{ outpoint }], outputs: [{ script_pubkey: script, value_sats: sats }] });
/** The kit's answer for a plan of transactions `t`, each [its input's outcome, its output's outcome]. */
const answer = (t, outcomes, levels) => ({
  checks: [check(TIP, true, '300 then 310'), ...t.flatMap((x, n) => [check(GONE, outcomes[n][0], x.inputs[0].outpoint), check(ARRIVED, outcomes[n][1], `${x.outputs[0].script_pubkey}: ${x.outputs[0].value_sats} sats`)]), check(KEPT, true, 'k:0: EXPOSED_ON_SPEND')],
  levels,
  deposits_on_migrated_scripts: [],
});

test('DERIVED: the check held to the versions of a plan keeps the kit\'s rules: every coin once, complete only when every check holds, each transaction once, the levels from the report before the first plan', () => {
  // The first plan, and the plan its fee was raised to: the same two coins each.
  const first = { value: { transactions: [tx('a:0', 's1', 950), tx('b:0', 's4', 850)] }, addresses: { s1: 'one', s4: 'four' }, sent: { 0: { txid: 'f0' }, 1: { txid: 'f1' } } };
  const raised = { value: { transactions: [tx('a:0', 's2', 900), tx('b:0', 's3', 800)] }, addresses: { s2: 'two', s3: 'three' }, sent: { 0: { txid: 'r0' }, 1: { txid: 'r1' } } };
  const before = [{ level: 'EXPOSED_AT_REST', before: { outputs: 3, sats: 2000 }, after: { outputs: 1, sats: 200 } }];
  // The first plan's first transaction arrived as it was, the second's replacement too.
  const outputs = [{ script_pubkey: 's1', value_sats: 950 }, { script_pubkey: 's3', value_sats: 800 }];
  const held = holdVersions([raised, first], [answer(raised.value.transactions, [[true, false], [true, true]], []), answer(first.value.transactions, [[true, true], [true, false]], before)], outputs);
  const gone = held.result.checks.filter((c) => c.name === GONE).map((c) => c.detail);
  assert.deepEqual(gone, ['a:0', 'b:0'], 'every coin once');
  assert.equal(held.result.ok, held.result.checks.every((c) => c.ok) && held.result.deposits_on_migrated_scripts.length === 0);
  assert.equal(held.result.ok, true);
  assert.deepEqual(held.rows.map((r) => [r.o.script_pubkey, r.addresses[r.o.script_pubkey]]), [['s1', 'one'], ['s3', 'three']], 'each transaction once, in the version that arrived');
  assert.deepEqual({ replaced: held.replaced, waiting: held.waiting, plan: held.plan, levels: held.result.levels }, { replaced: 1, waiting: [], plan: null, levels: before });
  // Neither version of the second transaction arrived: not complete, and its sendings are named.
  const late = holdVersions([raised, first], [answer(raised.value.transactions, [[true, false], [false, false]], []), answer(first.value.transactions, [[true, true], [false, false]], before)], outputs.slice(0, 1));
  assert.equal(late.result.ok, false);
  // Each sending with the rate its plan was made at (none here: these plans carry no context).
  assert.deepEqual(late.waiting, [{ txids: ['r1', 'f1'], rates: [] }]);
  // One plan: the kit's own check, check for check.
  const one = answer(first.value.transactions, [[true, true], [true, true]], before);
  const alone = holdVersions([first], [one], [{ script_pubkey: 's1', value_sats: 950 }, { script_pubkey: 's4', value_sats: 850 }]);
  assert.deepEqual(alone.result, { ...one, ok: true });
  assert.equal(alone.plan, first);
});

/** The window at its step 6, its one transaction finalized and the question "Send it now?" asked. */
function atConfirm() {
  Object.assign(p, {
    step: 'migrate-finalize',
    source: { kind: 'esplora', label: 'mempool.space', address: 'https://mempool.space/api' },
    plan: { text: '{}', value: { transactions: [{ inputs: [{ outpoint: 'a:0', value_sats: 1000 }], outputs: [{ script_pubkey: '0014ab', value_sats: 900, index: 1 }], fee_sats: 100, vsize_max: 110 }] }, addresses: { '0014ab': 'bcrt1qexample' } },
    psbts: { psbts: [{ base64: 'cHNidP8=', inputs: 1, qr: null }] },
    answers: { 0: [{ name: 'signed.psbt', text: 'x' }] },
    finalized: { 0: { txid: 'ab'.repeat(32), hex: '00', checks: 3, signatures: 1, ignored: [] } },
    sent: {}, confirm: 0, after: null, earlier: [], reading: null,
  });
}
const yes = () => all(PERSONAL_PAGES['migrate-finalize']()).find((n) => n.tag === 'button' && n.attrs['data-action'] === 'p-broadcast-yes-0');

test('DERIVED: run() never starts a call while another runs, whatever it is, and "Yes, send it" is drawn disabled meanwhile', async () => {
  atConfirm();
  const started = [];
  let release;
  const first = run(() => new Promise((ok) => { started.push('first'); release = ok; }));
  assert.equal(state.busy, true);
  await run(async () => { started.push('second'); });
  assert.equal(yes().attrs.disabled, '', 'disabled while a call runs');
  release();
  await first;
  assert.equal(state.busy, false);
  assert.deepEqual(started, ['first'], 'the second call was not run');
  assert.equal(yes().attrs.disabled, undefined, 'live once the call is done');
});

/** The window at its step 7, a check made with `min` confirmations, its one output 3 blocks deep. */
function checkedWith(min) {
  Object.assign(p, {
    step: 'migrate-after',
    source: { kind: 'file', label: null },
    plan: { text: '{}', value: { transactions: [tx('a:0', 's1', 900)] }, addresses: { s1: 'bcrt1qnew' } },
    earlier: [],
    minConf: String(min),
    after: {
      report: { text: '{}', value: { facts: { tip: { height: 110 }, history: 'complete' }, outputs: [{ script_pubkey: 's1', value_sats: 900, height: 108, level: 'EXPOSED_ON_SPEND' }] } },
      facts: '{}',
      min,
      result: { ok: true, checks: [check(ARRIVED, true, 's1: 900 sats, 3 confirmation(s)')], levels: [], deposits_on_migrated_scripts: [] },
      plan: null,
      rows: [{ o: { script_pubkey: 's1', value_sats: 900 }, addresses: { s1: 'bcrt1qnew' } }],
      replaced: 0,
      waiting: [],
    },
  });
  return textOf(PERSONAL_PAGES['migrate-after']());
}

test('PASSING: the last screen names the number of confirmations the check was made with', () => {
  assert.match(checkedWith(1), /The migration is complete Every planned output arrived with at least 1 confirmation;/);
  assert.match(checkedWith(3), /The migration is complete Every planned output arrived with at least 3 confirmations;/);
});

test('NEUTRAL: a number typed in the field after the check changes nothing the last screen says until the next check', () => {
  const said = checkedWith(3);
  p.minConf = '6';
  const again = textOf(PERSONAL_PAGES['migrate-after']());
  assert.equal(again, said);
  assert.doesNotMatch(again, /of 6|at least 6/);
});
