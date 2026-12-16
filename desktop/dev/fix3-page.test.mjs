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
// Since the external audit's cross-crate step (BMK-BCAST-13) the kit holds the versions of a plan
// itself (bmk-plan verify_versions) and the window reads its answer: `transactions` names each
// transaction across the versions and the version that counts for it.
const tx = (outpoint, script, sats) => ({ inputs: [{ outpoint }], outputs: [{ script_pubkey: script, value_sats: sats }] });
const ref = (version, index) => ({ version, index, name: version ? `tx-${index} of earlier plan ${version}` : `tx-${index}` });
const family = (members, counted, arrived, found) => ({ members, counted, arrived, found });

test('DERIVED: the window reads the kit\'s check of the versions of a plan as it is: each transaction once, in the version that counts, its sendings named while none arrived', () => {
  // The first plan, and the plan its fee was raised to: the same two coins each.
  const first = { value: { transactions: [tx('a:0', 's1', 950), tx('b:0', 's4', 850)] }, addresses: { s1: 'one', s4: 'four' }, sent: { 0: { txid: 'f0' }, 1: { txid: 'f1' } } };
  const raised = { value: { transactions: [tx('a:0', 's2', 900), tx('b:0', 's3', 800)] }, addresses: { s2: 'two', s3: 'three' }, sent: { 0: { txid: 'r0' }, 1: { txid: 'r1' } } };
  const levels = [{ level: 'EXPOSED_AT_REST', before: { outputs: 3, sats: 2000 }, after: { outputs: 1, sats: 200 } }];
  // The first plan's first transaction arrived as it was, the second's replacement too.
  const answer = { ok: true, alert: false, checks: [], levels, deposits_on_migrated_scripts: [], spent_elsewhere: [], notes: [], transactions: [
    family([ref(0, 0), ref(1, 0)], ref(1, 0), true, true),
    family([ref(0, 1), ref(1, 1)], ref(0, 1), true, true),
  ] };
  const held = holdVersions([raised, first], answer);
  assert.equal(held.result, answer, 'the kit\'s answer, as it is');
  assert.deepEqual(held.rows.map((r) => [r.o.script_pubkey, r.addresses[r.o.script_pubkey]]), [['s1', 'one'], ['s3', 'three']], 'each transaction once, in the version that arrived');
  assert.deepEqual({ replaced: held.replaced, waiting: held.waiting, plan: held.plan }, { replaced: 1, waiting: [], plan: null });
  // Neither version of the second transaction arrived: not complete, and its sendings are named.
  const late = holdVersions([raised, first], { ...answer, ok: false, transactions: [answer.transactions[0], family([ref(0, 1), ref(1, 1)], ref(0, 1), false, false)] });
  // Each sending with the rate its plan was made at (none here: these plans carry no context).
  assert.deepEqual(late.waiting, [{ txids: ['r1', 'f1'], rates: [] }]);
  // One plan: the kit's own check, and its plan.
  const alone = holdVersions([first], { ...answer, transactions: [family([ref(0, 0)], ref(0, 0), true, true), family([ref(0, 1)], ref(0, 1), true, true)] });
  assert.equal(alone.plan, first);
  assert.equal(alone.replaced, 0);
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
      result: { ok: true, checks: [{ name: 'a planned output arrived, script and amount, confirmed enough', ok: true, detail: 's1: 900 sats, 3 confirmation(s)' }], levels: [], deposits_on_migrated_scripts: [] },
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
