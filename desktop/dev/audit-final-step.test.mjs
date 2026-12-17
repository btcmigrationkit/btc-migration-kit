// The window's side of the audit's cross-crate step (16/12/2026), five test classes:
//
// * BMK-CUST-11: with an audit log open, the kit writes PSBTs and finalizes only under a policy: the
//   custodian window says so and keeps its buttons off until the policy is open; the person's own
//   window (no log) asks nothing;
// * BMK-BCAST-07: the confirmations the check after asks are the kit's range, 1 to 10,000;
// * BMK-BCAST-13: the versions of a plan are held by the kit alone (bmk-plan verify_versions); the
//   window reads its answer, and keeps no copy of the rule;
// * a migration whose new outputs were spent since (found on the main network's migration M6 while
//   the pictures of 0.2.0 were taken again): the report after no longer holds them, and the window
//   reads where they arrived and how deep from the kit's answer (`transactions[].arrivals`).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { needsPolicy, state } from '../ui/app.js';
import { MIN_CONFIRMATIONS, arrivalConfirmations, confirmationsText, holdVersions, kitArrivalOf } from '../ui/personal.js';

const UI = join(dirname(fileURLToPath(import.meta.url)), '..', 'ui');
const KIT = join(UI, '..', '..');

test('PASSING: with an audit log open and the policy open, the window writes the PSBTs and finalizes', () => {
  state.info = { writes_log: true };
  state.files.policy = { name: 'policy.json', text: '{}' };
  assert.equal(needsPolicy(), false);
});

test('BREAKING: with an audit log open and no policy, the window asks for the policy before the kit refuses (-32002)', () => {
  state.info = { writes_log: true };
  delete state.files.policy;
  assert.equal(needsPolicy(), true);
  const app = readFileSync(join(UI, 'app.js'), 'utf8');
  assert.match(app, /'data-action': 'write-psbts', disabled: needsPolicy\(\)/, 'the PSBT button is off');
  assert.match(app, /disabled: !answers\.length \|\| needsPolicy\(\)/, 'the finalize button is off');
});

test('NEUTRAL: the person\'s own window, which keeps no log, asks for no policy', () => {
  state.info = { writes_log: false };
  delete state.files.policy;
  assert.equal(needsPolicy(), false);
  state.info = null;
  assert.equal(needsPolicy(), false, 'before getinfo answered, nothing is held back');
});

test('INVERSE: the range of confirmations the window takes is the kit\'s own, from bmk-plan', () => {
  const after = readFileSync(join(KIT, 'crates/bmk-plan/src/after.rs'), 'utf8');
  const range = /pub const MIN_CONFIRMATIONS: RangeInclusive<u64> = (\d+)\.\.=([\d_]+);/.exec(after);
  assert.ok(range, 'the kit names its range');
  assert.deepEqual(MIN_CONFIRMATIONS, { least: Number(range[1]), most: Number(range[2].replace(/_/g, '')) });
});

test('DERIVED: the window keeps no copy of the rule of the versions: it reads the kit\'s families as they are', () => {
  const personal = readFileSync(join(UI, 'personal.js'), 'utf8');
  for (const gone of ['ofFamily', 'replacedBy', 'spender.set(', ".split(/[: ]/)"]) assert.ok(!personal.includes(gone), `no ${gone} left`);
  assert.match(personal, /rpc\('after', \{[^}]*earlier_plans:/s, 'one call, with the earlier plans');
  const version = (index, version = 0) => ({ version, index });
  const plan = { value: { transactions: [{ outputs: [{ script_pubkey: 's1', value_sats: 1 }] }] }, addresses: { s1: 'new' }, sent: {} };
  const answer = { ok: false, alert: true, checks: [], levels: [], deposits_on_migrated_scripts: [], notes: [], spent_elsewhere: [{ transaction: version(0), inputs: ['a:0'] }],
    transactions: [{ members: [version(0)], counted: version(0), arrived: false, found: false }] };
  const held = holdVersions([plan], answer);
  assert.equal(held.result, answer);
  assert.deepEqual(held.waiting, [{ txids: [], rates: [] }]);
});

// ---- A migration whose new outputs were spent since --------------------------------------------

/** The kit's answer for one transaction of the newest plan, counted, with `arrivals`. */
function answerWithArrivals(arrivals, counted = { version: 0, index: 0 }) {
  return { ok: true, alert: false, checks: [], transactions: [{ members: [counted], counted, arrived: true, found: true, arrivals }] };
}

const TIP_HEIGHT = 980_495;

test('PASSING: an output spent since reads arrived, with the confirmations the kit counted', () => {
  const answer = answerWithArrivals([{ outpoint: '7f32af:0', confirmations: 380 }]);
  const kitArrival = kitArrivalOf(answer, 0, 0);
  assert.deepEqual(kitArrival, { outpoint: '7f32af:0', confirmations: 380 });
  assert.equal(arrivalConfirmations(null, kitArrival, TIP_HEIGHT), 380);
  assert.equal(confirmationsText(380, 6), '380');
});

test('BREAKING: an output the kit says did not arrive, and that the report does not show, has no arrival', () => {
  const answer = answerWithArrivals([null]);
  assert.equal(kitArrivalOf(answer, 0, 0), null);
  assert.equal(arrivalConfirmations(null, null, TIP_HEIGHT), 0);
  const personal = readFileSync(join(UI, 'personal.js'), 'utf8');
  assert.match(personal, /hasArrived \? confirmationsText\(confirmations, need\) : 'not yet'/, 'it still reads not yet');
});

test('NEUTRAL: an output the report after shows reads its confirmations from its own height, whatever the kit says', () => {
  const outputAfter = { height: TIP_HEIGHT - 9, level: 'UNDETERMINED' };
  const kitArrival = { outpoint: 'x:0', confirmations: 1 };
  assert.equal(arrivalConfirmations(outputAfter, kitArrival, TIP_HEIGHT), 10);
  assert.equal(arrivalConfirmations({ level: 'UNDETERMINED' }, null, TIP_HEIGHT), 0, 'no height, no confirmation');
});

test('INVERSE: an arrival of an earlier version that counts, or of another transaction, is not read for this one', () => {
  const earlierCounted = answerWithArrivals([{ outpoint: 'fbe4da:0', confirmations: 380 }], { version: 1, index: 0 });
  assert.equal(kitArrivalOf(earlierCounted, 0, 0), null, 'the rows are the newest plan\'s outputs');
  const counted = answerWithArrivals([{ outpoint: '7f32af:0', confirmations: 380 }]);
  assert.equal(kitArrivalOf(counted, 1, 0), null, 'another transaction');
  assert.equal(kitArrivalOf(counted, undefined, 0), null, 'rows given without their place');
  assert.equal(kitArrivalOf({ transactions: [{ counted: { version: 0, index: 0 } }] }, 0, 0), null, 'an answer without arrivals');
});

test('DERIVED: below the confirmations needed, an output spent since reads "N of M", as one still unspent does', () => {
  const kitArrival = kitArrivalOf(answerWithArrivals([{ outpoint: '7f32af:0', confirmations: 6 }]), 0, 0);
  const confirmations = arrivalConfirmations(null, kitArrival, TIP_HEIGHT);
  assert.equal(confirmationsText(confirmations, 7), '6 of 7');
  assert.equal(confirmationsText(arrivalConfirmations({ height: TIP_HEIGHT - 5 }, null, TIP_HEIGHT), 7), '6 of 7');
});

test('PASSING: across the versions of a plan (Raise the fee), each row carries the arrival of the version that counts', () => {
  const newestVersion = { version: 0, index: 0 };
  const firstVersion = { version: 1, index: 0 };
  const raised = { value: { transactions: [{ outputs: [{ script_pubkey: 's1', value_sats: 17_218 }] }] }, addresses: { s1: 'new' }, sent: {} };
  const first = { value: { transactions: [{ outputs: [{ script_pubkey: 's1', value_sats: 17_318 }] }] }, addresses: { s1: 'new' }, sent: {} };
  const answer = { ok: true, alert: false, checks: [], levels: [], deposits_on_migrated_scripts: [], notes: [], spent_elsewhere: [],
    transactions: [{ members: [newestVersion, firstVersion], counted: newestVersion, arrived: true, found: true, arrivals: [{ outpoint: '7f32af:0', confirmations: 387 }] }] };
  const held = holdVersions([raised, first], answer);
  assert.equal(held.rows.length, 1);
  assert.equal(held.rows[0].o.value_sats, 17_218, 'the row is the output of the version that counts');
  assert.deepEqual(held.rows[0].kitArrival, { outpoint: '7f32af:0', confirmations: 387 });
  const withoutArrivals = holdVersions([raised, first], { ...answer, transactions: [{ ...answer.transactions[0], arrivals: undefined }] });
  assert.equal(withoutArrivals.rows[0].kitArrival, null, 'an answer without arrivals gives none');
});
