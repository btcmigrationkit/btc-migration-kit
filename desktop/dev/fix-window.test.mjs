// The window for an ordinary holder (lot fix-window, 2026-12-13): what the comprehension and the
// completeness audits asked of "Migrate a wallet", held in the five classes. The pages are drawn by the
// window's own code (ui/personal.js, ui/app.js, ui/plain.js) into a small document of this file; the
// window's own calls reach the real kit through the development server, as the desktop window's
// invoke() would. Regtest and the migration vectors' test keys only; no public server is asked.
//
//   node --test desktop/dev/fix-window.test.mjs   (the binaries of window.test.mjs: bmk-api in
//                                                  BMK_BIN_DIR, bmk-window-native in BMK_NATIVE)
//
//   PASSING  the plan proposes the server's estimate for about an hour, rounded up to the tenth, beside
//            Slow and Fast; on a server's partial history the window asks the kit to keep the Not
//            known outputs, and to move them once the box is ticked;
//   BREAKING  a fee rate the kit would refuse is refused by the window first, in plain words, and the
//            kit is not asked; a busy server is drawn with Try again and Choose another server; a
//            wallet that cannot receive says, at the plan, what to add;
//   NEUTRAL   on a complete history the window keeps nothing back and the plan is the vectors', to the
//            byte; without an estimate, the network's default rate and a note say so;
//   INVERSE  Raise the fee goes back to the plan at a higher rate, and the plan made again spends the
//            same outputs to the same address; the check after is complete with the first transaction
//            when it confirmed before its replacement;
//   DERIVED   every reason the planner keeps an output for has its sentence; the window counts
//            transactions from 1 and waits for as many confirmations as the command line; the kit's
//            sentences before signing are said plainly, or left to what the window already says.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { errorBanner, planWarning, state } from '../ui/app.js';
import { CONFIRMATIONS, PERSONAL_PAGES, PUBLIC_DATA_PAGE, checkAfter, form, keptReason, makePlan, p, proposedRate, raiseFee } from '../ui/personal.js';
import { planNote } from '../ui/plain.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(HERE, '..', '..');
const BIN = resolve(process.env.BMK_BIN_DIR ?? join(KIT, 'target', 'debug'));
const NATIVE = resolve(process.env.BMK_NATIVE ?? join(KIT, 'desktop', 'src-tauri', 'target', 'debug', 'bmk-window-native'));
for (const b of [join(BIN, 'bmk-api'), NATIVE]) if (!existsSync(b)) throw new Error(`${b} is missing (see window.test.mjs)`);

// ---- A small document, as in audit-ux.test.mjs ------------------------------------------------------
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
// The window's root, for render(): steps that move to another step draw it again.
const root = Object.assign(new Element0('div'), { querySelector: () => null, classList: { add() {}, remove() {} } });
globalThis.document = { createElement: (t) => new Element0(t), createElementNS: (_, t) => new Element0(t), createTextNode: (s) => new Text0(s), getElementById: () => root };
const all = (nodes) => nodes.flat(Infinity).filter(Boolean).flatMap((n) => [n, ...(n.kids ? all(n.kids) : [])]);
const textOf = (nodes) => nodes.flat(Infinity).filter(Boolean).map((n) => n.textContent).join(' ').replace(/\s+/g, ' ');
const buttons = (nodes) => all(nodes).filter((n) => n.tag === 'button');

// ---- The real kit, through the development server; the window's calls as its invoke() makes them ----
const work = mkdtempSync(join(tmpdir(), 'bmk-fix-window-'));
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
const ok = (r) => {
  if (r.error) throw new Error(JSON.stringify(r.error));
  return r.result;
};

const V = JSON.parse(readFileSync(join(KIT, 'vectors/migration/migration-vectors-1.json'), 'utf8'));
const c = V.cases.find((x) => x.id === 'wpkh-at-rest');
const wallet = ok(await post('/native', { command: 'wallet', params: { network: c.network, text: `${c.descriptors[0]}\n${c.destination}\n`, files: [] } }));
const destination = wallet.descriptors[1].checksum;
const scanned = ok(await post('/rpc', { jsonrpc: '2.0', id: 1, method: 'scan', params: { network: c.network, descriptors: wallet.descriptors.map((d) => d.descriptor), facts: c.facts } }));
const ESTIMATES = { server: 'mempool.space', fast: { blocks: 1, sat_vb: 12.53 }, normal: { blocks: 6, sat_vb: 5.2 }, slow: { blocks: 144, sat_vb: 1.027 } };

/** The window's state for a person's migration at the plan, from the vectors' complete history. */
function atPlan(extra = {}) {
  Object.assign(p, {
    network: c.network, wallet, facts: c.facts, report: { text: scanned.report, value: JSON.parse(scanned.report) },
    source: { kind: 'file', label: null }, fees: null, form: null, plan: null, earlier: [], raising: null,
    psbts: null, answers: {}, pasted: {}, finalized: {}, sent: {}, confirm: null, after: null, minConf: String(CONFIRMATIONS),
  }, extra);
  const f = form();
  Object.assign(f, { destination, fee_rate: String(c.plan_args.fee_rate_sat_vb), max_fee: String(c.plan_args.max_fee_sats) });
  calls.length = 0;
  state.error = null;
  return f;
}

/** The same report, read as a server's partial history reads it: Not known where no spend was seen. */
function partialReport() {
  const v = JSON.parse(scanned.report);
  v.facts.history = 'partial';
  for (const o of v.outputs) if (o.level === 'EXPOSED_ON_SPEND') o.level = 'UNDETERMINED';
  return { text: JSON.stringify(v), value: v };
}

// ---- PASSING --------------------------------------------------------------------------------------

test('PASSING: the plan proposes the server\'s estimate for about an hour, rounded up to the tenth, beside Slow and Fast', () => {
  atPlan({ network: 'bitcoin', fees: ESTIMATES, form: null });
  p.form = null;
  assert.equal(form().fee_rate, '5.2');
  assert.deepEqual([proposedRate('slow'), proposedRate('normal'), proposedRate('fast')], [1.1, 5.2, 12.6]);
  const speeds = buttons(PERSONAL_PAGES['migrate-plan']()).filter((b) => b.attrs['data-speed']).map((b) => b.textContent.replace(/\s+/g, ' ').trim());
  assert.deepEqual(speeds, ['Slow, about a day: 1.1 sat/vB', 'Normal, about an hour: 5.2 sat/vB', 'Fast, the next blocks: 12.6 sat/vB']);
  assert.match(textOf(PERSONAL_PAGES['migrate-plan']()), /From mempool\.space's estimates, read with the chain/);
});

test('PASSING: on a server\'s partial history the window asks the kit to keep the Not known outputs, and to move them once the box is ticked', async () => {
  const f = atPlan({ report: partialReport() });
  await makePlan().catch(() => null);
  const asked = () => calls.find(([m]) => m === 'plan')?.[1];
  assert.equal(asked().accept_partial_history, true);
  assert.equal(asked().keep_undetermined, true, 'kept unless asked');
  assert.match(textOf(PERSONAL_PAGES.report()), /Also move the Not known outputs/);
  f.move_unknown = true;
  calls.length = 0;
  await makePlan().catch(() => null);
  assert.equal(asked().keep_undetermined, false, 'moved once the box is ticked');
});

// ---- BREAKING -------------------------------------------------------------------------------------

test('BREAKING: a fee rate the kit would refuse is refused by the window first, in plain words, and the kit is not asked', async () => {
  for (const rate of ['0', '0.05', '1.2345', 'two', '', '-1']) {
    atPlan().fee_rate = rate;
    await assert.rejects(makePlan(), /Give a fee rate of at least 0\.1 sat\/vB: a whole number or a decimal of at most three places/, rate);
    assert.deepEqual(calls, [], `${rate}: nothing asked of the kit`);
  }
  atPlan().max_fee = '20,000';
  await assert.rejects(makePlan(), /most fee for one transaction as a whole number of sats/);
});

test('BREAKING: a busy server is drawn with Try again and Choose another server, the server\'s words folded', () => {
  state.error = { kind: 'busy', message: 'mempool.space answered with an error (429: Too Many Requests): it is busy, or limits how much one computer asks. Try again in a minute, or choose another server.', detail: 'GET /x: HTTP 429: Too Many Requests' };
  state.retry = () => {};
  try {
    const b = errorBanner(() => {});
    assert.equal(b.attrs['data-error'], 'busy');
    assert.match(b.textContent, /The server is busy/);
    assert.deepEqual(buttons([b]).map((x) => x.attrs['data-action']), ['retry', 'other-server']);
    assert.ok(all([b]).some((n) => n.tag === 'details' && n.textContent.includes('HTTP 429')), 'the server\'s words, folded');
  } finally {
    state.error = null;
    state.retry = null;
  }
});

test('BREAKING: a wallet that cannot receive says at the plan what to add, in a person\'s words', () => {
  const addresses = { network: c.network, descriptors: [{ descriptor: 'addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)', checksum: 'x', type: 'address', destination: false }], notes: [] };
  atPlan({ wallet: addresses, form: null });
  p.form = null;
  const shown = textOf(PERSONAL_PAGES['migrate-plan']());
  assert.match(shown, /Nothing here can receive the coins/);
  assert.match(shown, /add your xpub\/zpub with its origin, or your descriptors, on step 1/);
  assert.doesNotMatch(shown, /hash \(wpkh, sh\(wpkh\)/, 'no descriptor words');
});

// ---- NEUTRAL --------------------------------------------------------------------------------------

test('NEUTRAL: on a complete history the window keeps nothing back, and the plan is the vectors\', to the byte', async () => {
  atPlan();
  await makePlan();
  const asked = calls.find(([m]) => m === 'plan')[1];
  assert.equal(asked.keep_undetermined, false);
  assert.equal(asked.accept_partial_history, false);
  assert.equal(p.plan.text, c.plan.text);
});

test('NEUTRAL: without an estimate, the network\'s default rate, and a note that says it is one', () => {
  for (const [network, rate] of [['bitcoin', '4'], ['regtest', '2'], ['testnet4', '2']]) {
    atPlan({ network });
    p.form = null;
    assert.equal(form().fee_rate, rate, network);
  }
  assert.match(textOf(PERSONAL_PAGES['migrate-plan']()), /No estimate from the server: this rate is a default/);
  assert.equal(buttons(PERSONAL_PAGES['migrate-plan']()).filter((b) => b.attrs['data-speed']).length, 0);
});

// ---- INVERSE --------------------------------------------------------------------------------------

test('INVERSE: Raise the fee goes back to the plan at a higher rate, and the plan made again spends the same outputs to the same address', async () => {
  atPlan();
  await makePlan();
  const first = p.plan.value;
  p.sent = { 0: { txid: 'ab'.repeat(32), label: 'mempool.space' } };
  raiseFee();
  assert.equal(p.step, 'migrate-plan');
  assert.equal(p.plan, null, 'the plan is made again');
  assert.equal(form().fee_rate, '3', `max(2 + 1, 2 x 1.5): ${form().fee_rate}`);
  assert.equal(p.earlier[0].value.digest, first.digest);
  assert.deepEqual(p.raising.txids, ['ab'.repeat(32)]);
  assert.match(textOf(PERSONAL_PAGES['migrate-plan']()), /Raising the fee: 2 to 3 sat\/vB/);
  await makePlan();
  const again = p.plan.value;
  const spent = (v) => v.transactions.flatMap((t) => t.inputs.map((i) => i.outpoint)).sort();
  const to = (v) => v.transactions.flatMap((t) => t.outputs.map((o) => o.script_pubkey)).sort();
  assert.deepEqual(spent(again), spent(first));
  assert.deepEqual(to(again), to(first));
  assert.ok(again.transactions[0].fee_sats > first.transactions[0].fee_sats);
});

test('INVERSE: the check after is complete with the first transaction when it confirmed before its replacement', async () => {
  atPlan();
  await makePlan();
  raiseFee();
  await makePlan();
  state.files['p-facts-after'] = { name: 'facts-after.json', text: c.after.facts };
  try {
    await checkAfter();
    assert.equal(p.after.result.ok, true, JSON.stringify(p.after.result.checks.filter((x) => !x.ok)));
    assert.equal(p.after.plan, p.earlier[0], 'the first plan\'s transaction is the one on chain');
    assert.match(textOf(PERSONAL_PAGES['migrate-after']()), /The first transaction confirmed/);
    assert.match(textOf(PERSONAL_PAGES['migrate-after']()), /The migration is complete/);
  } finally {
    delete state.files['p-facts-after'];
  }
});

// ---- DERIVED --------------------------------------------------------------------------------------

test('DERIVED: every reason the planner keeps an output for has its sentence, with what would move it', () => {
  const lib = readFileSync(join(KIT, 'crates/bmk-plan/src/lib.rs'), 'utf8');
  const words = [...lib.matchAll(/KeptReason::[A-Za-z]+ => "([a-z_]+)"/g)].map((m) => m[1]);
  // paid_by_this_migration: 0.1.3, a plan made again keeps the migration's own new addresses (lot fonds, M5).
  assert.deepEqual(words, ['exposed_on_spend', 'not_exposed', 'small', 'no_descriptor', 'undetermined', 'paid_by_this_migration']);
  for (const w of words) {
    const said = keptReason(w, 'mempool.space');
    assert.match(said, /^[A-Z0-9].*\.$/, w);
    assert.doesNotMatch(said, /_/, w);
  }
  // Corrected in 0.1.3 (lot suite-b): the amount written with a narrow no-break space between its groups of digits.
  assert.match(keptReason('small'), /Tick Move outputs of 10\u202f000 sats or less too/);
  assert.match(keptReason('undetermined', 'mempool.space'), /no key seen by mempool\.space\. Tick Also move the Not known outputs/);
});

test('DERIVED: the window counts transactions from 1 and waits for as many confirmations as the command line', () => {
  // The option's attribute spans several lines since rustfmt laid it out (BMK-BCAST-07 gave it a range).
  const cli = Number(/long = "min-confirmations",[^)]*?default_value_t = (\d+)/.exec(readFileSync(join(KIT, 'crates/bmk-cli/src/migrate.rs'), 'utf8'))[1]);
  assert.equal(CONFIRMATIONS, cli);
  assert.match(readFileSync(join(KIT, 'desktop/ui/personal.js'), 'utf8'), /minConf: String\(CONFIRMATIONS\)/, 'the After step starts from it');
  assert.match(planWarning({ first_sat_to_fee: { transaction: 0, outpoints: ['aa:0'] } })[1], /^Transaction 1:/);
  assert.equal(PUBLIC_DATA_PAGE, 'docs.btcmigrationkit.com/guide/find-your-public-data');
  assert.ok(existsSync(join(KIT, 'docs/guide/find-your-public-data.md')), 'the page the window names is the guide\'s');
});

test('DERIVED: the kit\'s sentences before signing are said plainly, or left to what the window already says', () => {
  const txid = 'cd'.repeat(32);
  const waiting = planNote(`transaction 0 spends aa:1, which ${txid}, a transaction waiting in the mempool, already spends (as the server said when the facts were read): if that is a payment you made, this plan would replace it`);
  assert.equal(waiting[0], 'A transaction waiting already spends this');
  assert.match(waiting[1], /^Transaction 1 of the plan spends aa:1, which a transaction waiting in the mempool \(cdcdcdcdcd…cdcdcdcdcd\) already spends/);
  assert.match(waiting[1], /If it is a payment you made, this plan would replace it at a higher fee and the payment would not happen/);
  // The link between addresses and the plan's own warnings: said by the window's banner and planWarning.
  for (const covered of [
    'transaction 0 spends 3 addresses: moving several addresses in one transaction tells the chain they belong together, for anyone to see from then on',
    'transaction 0 links the clusters salary, savings',
    'transactions 0 to 2: one transaction for these outputs would weigh more than the 400,000 weight units a node relays, so the plan makes 3 transactions, each signed and broadcast on its own',
    'transaction 1: the fee is large enough that the first sat of aa:0 goes to it; an inscription or a rune on that sat would be lost',
  ]) assert.equal(planNote(covered), null, covered);
  const unknown = planNote('something new about --per-cluster and UNDETERMINED outputs');
  assert.deepEqual(unknown, ['Read before signing', 'Something new about per_cluster and Not known outputs']);
});
