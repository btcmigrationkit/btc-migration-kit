// The gaps the migration through the local API found on the main network (the matrix's M5, its files
// in examples/mainnet-matrix-2026-12/local-api/), the window's side: a plan made again gives the kit
// the versions before it, and the window's check after across the versions (holdVersions) says what
// the kit's says (bmk-ops after_versions, its earlier_plans). The window's own functions, the real kit
// through the development server, as fix-window.test.mjs reaches it.
//
//   node --test desktop/dev/fix3-m5.test.mjs   (the binaries of window.test.mjs: bmk-api in
//                                               BMK_BIN_DIR, bmk-window-native in BMK_NATIVE)
//
//   PASSING   the rest of the plan, made after the first transaction was sent, gives the kit the plan
//             before it: one transaction, the one the migration sent, the first plan's output kept as
//             the migration's own, with its sentence;
//   BREAKING  an earlier plan changed after it was made is refused, and no plan is shown;
//   NEUTRAL   without an earlier plan, the plan is the one the migration made, to the byte;
//   INVERSE   the three versions made again: the window's check after and the kit's say complete, check
//             for check;
//   DERIVED   the migration's own three plans: the window's check after and the kit's say the same,
//             not complete, check for check, deposit for deposit.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { state } from '../ui/app.js';
import { form, holdVersions, keptReason, makePlan, p } from '../ui/personal.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(HERE, '..', '..');
const BIN = resolve(process.env.BMK_BIN_DIR ?? join(KIT, 'target', 'debug'));
const NATIVE = resolve(process.env.BMK_NATIVE ?? join(KIT, 'desktop', 'src-tauri', 'target', 'debug', 'bmk-window-native'));
for (const b of [join(BIN, 'bmk-api'), NATIVE]) if (!existsSync(b)) throw new Error(`${b} is missing (see window.test.mjs)`);

const M5 = join(KIT, 'examples', 'mainnet-matrix-2026-12', 'local-api');
const read = (f) => readFileSync(join(M5, f), 'utf8');

// ---- The real kit, through the development server ---------------------------------------------------
const work = mkdtempSync(join(tmpdir(), 'bmk-fix3-m5-'));
const srv = spawn(process.execPath, [join(HERE, 'serve.mjs'), '--api', join(BIN, 'bmk-api'), '--log', join(work, 'audit.log'), '--native', NATIVE], { stdio: ['ignore', 'pipe', 'inherit'] });
const origin = await new Promise((ok, ko) => {
  let out = '';
  srv.on('exit', (code) => ko(new Error(`serve.mjs stopped (${code})`)));
  srv.stdout.on('data', (b) => {
    out += b;
    const m = out.match(/window (http:\/\/127\.0\.0\.1:\d+)\//);
    if (m) ok(m[1]);
  });
});
test.after(() => {
  srv.kill();
  rmSync(work, { recursive: true, force: true });
});
function post(path, body) {
  const u = new URL(origin);
  const data = JSON.stringify(body);
  return new Promise((ok, ko) => {
    const r = request({ host: u.hostname, port: u.port, method: 'POST', path, headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(data) } }, (res) => {
      const parts = [];
      res.on('data', (c) => parts.push(c));
      res.on('end', () => ok(JSON.parse(Buffer.concat(parts).toString('utf8'))));
    });
    r.on('error', ko);
    r.end(data);
  });
}
/** The calls the window made, in order: [command or method, params]. */
const calls = [];
globalThis.__TAURI__ = {
  core: {
    invoke: async (cmd, args) => {
      const [name, params] = cmd === 'rpc' ? [args.method, args.params] : [cmd, args.params];
      calls.push([name, params]);
      const r = cmd === 'rpc' ? await post('/rpc', { jsonrpc: '2.0', id: 1, method: name, params }) : await post('/native', { command: name, params });
      if (r.error) throw r.error;
      return r.result;
    },
  },
};
const kit = async (method, params) => {
  const r = await post('/rpc', { jsonrpc: '2.0', id: 1, method, params });
  if (r.error) throw new Error(JSON.stringify(r.error));
  return r.result;
};

const descriptors = read('descriptors.txt').split('\n').map((l) => l.trim()).filter(Boolean);
const wallet = await (async () => {
  const r = await post('/native', { command: 'wallet', params: { network: 'bitcoin', text: `${descriptors.join('\n')}\n`, files: [] } });
  if (r.error) throw new Error(JSON.stringify(r.error));
  return r.result;
})();
const STEPS = { '1-first': ['1', 1, 250], '2-rest': ['0.1', 0.1, 40], '3-raised': ['1.1', 1.1, 260] };

/** A plan of `step` as the local API made it, knowing `earlier` (texts). */
const planOf = async (step, earlier) => (await kit('plan', {
  network: 'bitcoin', report: read(`${step}/report.json`), facts: read(`${step}/facts.json`), descriptors,
  destination: descriptors[0], fee_rate: STEPS[step][1], max_fee: STEPS[step][2], per_cluster: true, include_small: true,
  labels: read('labels.jsonl'), accept_partial_history: true, earlier_plans: earlier,
})).plan;

/** The window at its plan step on the chain read for `step`, as the person filled the form in the migration. */
function atPlan(step, earlier) {
  const report = read(`${step}/report.json`);
  Object.assign(p, {
    network: 'bitcoin', wallet, facts: read(`${step}/facts.json`), report: { text: report, value: JSON.parse(report) },
    source: { kind: 'file', label: null }, fees: null, form: null, plan: null, earlier, raising: null,
    psbts: null, answers: {}, pasted: {}, finalized: {}, sent: {}, confirm: null, after: null,
  });
  state.files['p-labels'] = { name: 'labels.jsonl', text: read('labels.jsonl') };
  const receive = wallet.descriptors.find((d) => d.descriptor.includes('/0/*'));
  Object.assign(form(), { destination: receive.checksum, fee_rate: STEPS[step][0], max_fee: String(STEPS[step][2]), per_cluster: true, include_small: true, move_unknown: true });
  calls.length = 0;
}
const planCall = () => calls.filter(([name]) => name === 'plan').at(-1)?.[1];

/** The window's check after of `versions` (texts, newest first, each with the report it was made from) and the kit's. */
async function bothChecks(versions) {
  const after = read('after/report-after.json');
  const results = [];
  for (const [plan, report] of versions) results.push(await kit('after', { plan, before: read(report), after, min_confirmations: 6 }));
  const held = holdVersions(versions.map(([plan]) => ({ value: JSON.parse(plan), addresses: {}, sent: {} })), results, JSON.parse(after).outputs);
  const [[newest, report], ...earlier] = versions;
  const theirs = await kit('after', { plan: newest, before: read(report), after, min_confirmations: 6, earlier_plans: earlier.map(([t]) => t) });
  return { window: held.result, kit: theirs };
}
const same = ({ window, kit: theirs }) => {
  assert.equal(window.ok, theirs.ok);
  assert.deepEqual(window.checks.map((c) => [c.name, c.ok, c.detail]), theirs.checks.map((c) => [c.name, c.ok, c.detail]));
  assert.deepEqual(window.deposits_on_migrated_scripts, theirs.deposits_on_migrated_scripts);
};

test('PASSING: the rest of the plan, made after the first transaction was sent, keeps the first plan\'s output as the migration\'s own', async () => {
  const first = read('1-first/plan.json');
  atPlan('2-rest', [{ text: first, value: JSON.parse(first), addresses: {}, sent: { 1: { txid: JSON.parse(first).transactions[1].txid } }, report: null }]);
  await makePlan();
  assert.deepEqual(planCall().earlier_plans, [first], 'the plan before it, given to the kit');
  const made = p.plan.value;
  const was = JSON.parse(read('2-rest/plan.json'));
  assert.equal(made.transactions.length, 1);
  assert.equal(made.transactions[0].unsigned_tx, was.transactions[0].unsigned_tx, 'the transaction the migration sent');
  assert.deepEqual(made.kept, [{ outpoint: `${JSON.parse(first).transactions[1].txid}:0`, reason: 'paid_by_this_migration' }]);
  assert.match(keptReason('paid_by_this_migration'), /^Already migrated: a new address of this migration/);
});

test('BREAKING: an earlier plan changed after it was made is refused, and no plan is shown', async () => {
  const changed = JSON.parse(read('1-first/plan.json'));
  changed.transactions[0].fee_sats += 1;
  atPlan('2-rest', [{ text: JSON.stringify(changed), value: changed, addresses: {}, sent: {}, report: null }]);
  await assert.rejects(makePlan(), (e) => /^Earlier plan 1: plan refused: its digest is not the SHA-256 of its content/.test(e.message) && /^earlier plan 1: plan refused: /.test(e.detail));
  assert.equal(p.plan, null);
});

test('NEUTRAL: without an earlier plan, the plan is the one the migration made, to the byte', async () => {
  atPlan('2-rest', []);
  await makePlan();
  assert.deepEqual(planCall().earlier_plans, []);
  assert.equal(p.plan.text, read('2-rest/plan.json'));
});

test('INVERSE: the three versions made again: the window\'s check after and the kit\'s say complete, check for check', async () => {
  const first = read('1-first/plan.json');
  const second = await planOf('2-rest', [first]);
  const third = await planOf('3-raised', [second, first]);
  const both = await bothChecks([[third, '3-raised/report.json'], [second, '2-rest/report.json'], [first, '1-first/report.json']]);
  same(both);
  assert.equal(both.kit.ok, true, JSON.stringify(both.kit.checks.filter((c) => !c.ok)));
  assert.equal(both.kit.checks.filter((c) => c.name === 'a planned output was replaced').length, 4, 'T2 and the first plan\'s transaction 0, two outputs each');
});

test('DERIVED: the migration\'s own three plans: the window\'s check after and the kit\'s say the same, not complete', async () => {
  const both = await bothChecks([['3-raised/plan.json', '3-raised/report.json'], ['2-rest/plan.json', '2-rest/report.json'], ['1-first/plan.json', '1-first/report.json']].map(([plan, report]) => [read(plan), report]));
  same(both);
  assert.equal(both.kit.ok, false);
  // What stops it: the output of the first transaction, moved again by a second transaction of the second and
  // the third plan, never signed.
  const failed = both.kit.checks.filter((c) => !c.ok).map((c) => c.name);
  assert.deepEqual(failed, ['a spent output is gone', 'a planned output arrived, script and amount, confirmed enough']);
});
