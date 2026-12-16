// The window's side of the external audit's cross-crate step (16/12/2026), five test classes:
//
// * BMK-CUST-11: with an audit log open, the kit writes PSBTs and finalizes only under a policy: the
//   custodian window says so and keeps its buttons off until the policy is open; the person's own
//   window (no log) asks nothing;
// * BMK-BCAST-07: the confirmations the check after asks are the kit's range, 1 to 10,000;
// * BMK-BCAST-13: the versions of a plan are held by the kit alone (bmk-plan verify_versions); the
//   window reads its answer, and keeps no copy of the rule.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { needsPolicy, state } from '../ui/app.js';
import { MIN_CONFIRMATIONS, holdVersions } from '../ui/personal.js';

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
