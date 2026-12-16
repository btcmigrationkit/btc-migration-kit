// The kit's window outside a browser, against the real bmk-api and the window's own commands:
//
//   node --test desktop/dev/window.test.mjs      (after cargo build -p bmk-api -p bmk-custody, and in
//                                                 desktop/src-tauri cargo build --features dev-native
//                                                 --bin bmk-window-native; BMK_BIN_DIR and BMK_NATIVE
//                                                 name others)
//
//   PASSING  the development server serves the window and passes its calls to the kit: the demo's
//            policy is read, approved by two of three, and the demo's plan holds to it; a person's
//            wallet is read by the window's own commands and gives the vectors' report and plan;
//   BREAKING  a path out of ui/, a file of a type the window has not, an encoded NUL, a POST elsewhere
//            than /rpc and /native and a DELETE are refused; the server refuses to start without its
//            arguments; a recovery phrase or a private key is refused and never repeated; a server on
//            another machine not agreed to, and one that does not answer, are refused;
//   NEUTRAL   the files are served as they are on disk, under the window's own CSP; nothing serves the
//            cookie, and no answer carries it; reading a wallet twice gives the same descriptors;
//   INVERSE  a call the kit refuses comes back as the API's JSON-RPC error, its code and message; a
//            refusal of the window's own commands as their kind and message;
//   DERIVED   the window's helpers: counts in the singular and the plural, times in UTC, every event the
//            kit writes to the log read as a sentence; every icon the window names is drawn; no
//            style attribute in its code (its CSP allows none); its texts carry no em dash; the levels
//            it explains are BIP 362's, in its words.
//
// And its refusals in plain words (13/12): a server that does not answer says so and what to do
// (PASSING); a server on another machine says what to do in the window, a recovery phrase is refused
// in whole sentences (BREAKING); what a server answered and the kit refuses keeps the server's words
// (NEUTRAL); a transaction the window cannot send names a public server's broadcast page, a node an
// option (INVERSE); the broadcast pages are the public servers' own, and no text of the window asks
// for a node or names an option of the command line (DERIVED).
//
// And the plan's destination and the gap limit (13/12, fix-journey): from a plain xpub whose coins are
// on pkh, pkh is proposed on the receive path (PASSING); a descriptor that cannot receive is never
// proposed, even holding the coins (BREAKING); a wallet with one destination proposes it, as before
// (NEUTRAL); coins on wpkh make wpkh proposed, pkh coming first only when the coins cannot tell
// (INVERSE); the gap limit set on the Chain data step is what the facts and the scan read with, from
// 1 to 1,000 (DERIVED).
//
// And the signer's answer given as the transaction it finalized (13/12), as a Coldcard gives it back
// once its signatures are complete: its -final.txn finalizes to the plan's transaction (PASSING);
// another plan's transaction is refused, saying so (BREAKING); a text file reaches the kit as it is,
// the published PSBT answer as before (NEUTRAL); a binary file, PSBT or transaction, reaches it as
// its hex and finalizes (INVERSE); both answer buttons take a .txn and read bytes, and the window
// says a signed transaction is taken (DERIVED).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { args, fileOf } from './serve.mjs';
import { writeDemo } from './demo.mjs';
import { ICONS } from '../ui/icons.js';
import { ANSWER_FILES, PUSH_PAGES, answerText, count, eventText, planWarning, utc } from '../ui/app.js';
import { LEVELS, PUBLIC_SERVERS, form, gapLimit, p as personal } from '../ui/personal.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(HERE, '..', '..');
const UI = resolve(HERE, '..', 'ui');
const BIN = resolve(process.env.BMK_BIN_DIR ?? join(KIT, 'target', 'debug'));
for (const b of ['bmk-api', 'bmk-custody']) {
  if (!existsSync(join(BIN, b))) throw new Error(`${join(BIN, b)} is missing: cargo build -p bmk-api -p bmk-custody first`);
}
const NATIVE = resolve(process.env.BMK_NATIVE ?? join(KIT, 'desktop', 'src-tauri', 'target', 'debug', 'bmk-window-native'));
if (!existsSync(NATIVE)) throw new Error(`${NATIVE} is missing: in desktop/src-tauri, cargo build --features dev-native --bin bmk-window-native first`);

const work = mkdtempSync(join(tmpdir(), 'bmk-window-test-'));
const demo = writeDemo(join(BIN, 'bmk-custody'), join(work, 'demo'));
const file = (name) => readFileSync(join(demo.out, name), 'utf8');

/**
 * Starts the development server, with the custodian's audit log when `logFile` names one, without a
 * log otherwise (the person's own window); resolves with its origin and the process.
 */
function serve(logFile) {
  const logArguments = logFile ? ['--log', logFile] : [];
  const child = spawn(process.execPath, [join(HERE, 'serve.mjs'), '--api', join(BIN, 'bmk-api'), ...logArguments, '--native', NATIVE], { stdio: ['ignore', 'pipe', 'pipe'] });
  return new Promise((ok, ko) => {
    let out = '';
    child.on('exit', (code) => ko(new Error(`serve.mjs stopped (${code})`)));
    child.stdout.on('data', (b) => {
      out += b;
      const m = out.match(/window (http:\/\/127\.0\.0\.1:\d+)\//);
      if (m) ok({ origin: m[1], child });
    });
  });
}

/** One HTTP exchange: status, headers, body as text. */
function http(origin, method, path, body) {
  const u = new URL(origin);
  return new Promise((ok, ko) => {
    const r = request({ host: u.hostname, port: u.port, method, path, headers: body ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } : {} }, (res) => {
      const parts = [];
      res.on('data', (c) => parts.push(c));
      res.on('end', () => ok({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts).toString('utf8') }));
    });
    r.on('error', ko);
    r.end(body);
  });
}

const call = async (origin, method, params) => JSON.parse((await http(origin, 'POST', '/rpc', JSON.stringify({ jsonrpc: '2.0', id: 9, method, params }))).body);
const native = async (origin, command, params) => JSON.parse((await http(origin, 'POST', '/native', JSON.stringify({ command, params }))).body);
const vector = JSON.parse(readFileSync(join(KIT, 'vectors/migration/migration-vectors-1.json'), 'utf8')).cases.find((c) => c.id === 'wpkh-at-rest');

const server = await serve(join(work, 'audit.log'));
// The person's own window keeps no audit log: its finalize asks for no policy (BMK-CUST-11 holds a
// server that keeps a log to one).
const personalServer = await serve(null);
test.after(() => {
  server.child.kill();
  personalServer.child.kill();
  rmSync(work, { recursive: true, force: true });
});

test('PASSING: the server serves the window and passes its calls to the kit: the demo policy approved, its plan held to it', async () => {
  const page = await http(server.origin, 'GET', '/');
  assert.equal(page.status, 200);
  assert.match(page.body, /<script type="module" src="app.js"><\/script>/);
  const info = await call(server.origin, 'getinfo', {});
  assert.equal(info.result.name, 'btc-migration-kit');
  assert.equal(info.result.writes_log, true);
  const p = await call(server.origin, 'custody_policy', { policy: file('policy.json'), approvals: file('approvals.jsonl') });
  assert.deepEqual(p.result.policy_quorum.approved_by, ['Treasury', 'Risk']);
  assert.equal(p.result.policy_quorum.met, true);
  assert.deepEqual(p.result.approvers.map((a) => a.name), ['Treasury', 'Risk', 'Operations']);
  const c = await call(server.origin, 'custody_check', { policy: file('policy.json'), approvals: file('approvals.jsonl'), plan: file('plan.json') });
  assert.equal(c.result.ok, true, JSON.stringify(c));
  assert.deepEqual(c.result.plan_quorum.approved_by, ['Treasury', 'Operations']);
  const log = await call(server.origin, 'log_verify', { policy: file('policy.json') });
  assert.equal(log.result.ok, true);
  assert.equal(log.result.events.at(-1).event.step, 'check');
});

test('BREAKING: a path out of ui/, an unknown type, an encoded NUL, a POST elsewhere and a DELETE are refused; arguments missing stop the server', async () => {
  for (const path of ['/../Cargo.toml', '/%2e%2e/%2e%2e/Cargo.toml', '/..%2f..%2fCargo.toml', '/fonts/../../dev/serve.mjs', '/index.html%00.js', '/%E0%A4%A', '/nothing.html']) {
    assert.equal((await http(server.origin, 'GET', path)).status, 404, path);
  }
  assert.equal(fileOf('/../../Cargo.toml'), null);
  assert.equal(fileOf('/app.json'), null, 'a type the window has not');
  assert.equal((await http(server.origin, 'POST', '/', '{}')).status, 404);
  assert.equal((await http(server.origin, 'DELETE', '/index.html')).status, 404);
  assert.throws(() => args([]), /usage/);
  assert.throws(() => args(['--log', 'y']), /usage/, 'the API is the one argument it needs');
  assert.throws(() => args(['--api', 'x', '--log']), /usage/, 'an option without its value');
  assert.throws(() => args(['--api', 'x', '--log', 'y', '--other', 'z']), /usage/);
  assert.equal(args(['--api', 'x']).log, undefined, 'without --log, no audit log: the person\'s own window');
  const r = spawnSync(process.execPath, [join(HERE, 'serve.mjs'), '--log', join(work, 'unused.log')], { encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /usage/);
});

test('NEUTRAL: the files are served as they are on disk under the window\'s CSP; nothing serves the cookie or carries it', async () => {
  const csp = readFileSync(join(UI, 'index.html'), 'utf8').match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  for (const name of ['index.html', 'app.js', 'personal.js', 'app.css', 'icons.js', 'logo.svg', 'vendor/qrcode-generator-2.0.4.mjs']) {
    const r = await http(server.origin, 'GET', `/${name}`);
    assert.equal(r.status, 200, name);
    assert.equal(r.body, readFileSync(join(UI, name), 'utf8'), name);
    assert.equal(r.headers['content-security-policy'], csp, name);
  }
  for (const path of ['/api.cookie', '/cookie', '/../api.cookie']) assert.equal((await http(server.origin, 'GET', path)).status, 404, path);
  const answers = [await call(server.origin, 'getinfo', {}), await call(server.origin, 'custody_policy', { policy: 'x' })];
  for (const a of answers) assert.doesNotMatch(JSON.stringify(a), /__cookie__/);
});

test('INVERSE: a call the kit refuses comes back as the API\'s error, its code and message', async () => {
  const a = await call(server.origin, 'custody_policy', { policy: file('plan.json') });
  assert.equal(a.error.code, -32003);
  assert.ok(a.error.message.length > 0);
  const b = await call(server.origin, 'no_such_method', {});
  assert.equal(b.error.code, -32601);
  const c = await call(server.origin, 'psbt', { plan: file('plan.json'), signer: 'coldcard-q', policy: file('policy.json'), approvals: file('approvals.jsonl').split('\n').slice(0, 2).join('\n') + '\n' });
  assert.equal(c.error.code, -32007, 'the plan without its approvals: nothing returned');
  assert.equal(c.result, undefined);
});

test('DERIVED: the helpers count, date and read every log event; every icon is drawn; no style attribute; no em dash', () => {
  assert.equal(count(1, 'entry', 'entries'), '1 entry');
  assert.equal(count(7, 'entry', 'entries'), '7 entries');
  assert.equal(count(2, 'input'), '2 inputs');
  assert.equal(count(1200, 'output'), '1,200 outputs');
  assert.equal(utc(0), '1970-01-01 00:00:00');
  assert.equal(utc(1797079896), '2026-12-12 12:51:36');
  // Every kind of event the kit writes (bmk, bmk-custody, the API) reads as a sentence, never as its code.
  const kinds = new Set();
  for (const dir of ['crates/bmk-custody/src', 'crates/bmk-custody/src/bin', 'crates/bmk-cli/src', 'crates/bmk-api/src', 'crates/bmk-ops/src']) {
    // approval.rs writes approvals (of a policy or a plan), not log events.
    for (const f of readdirSync(join(KIT, dir)).filter((x) => x.endsWith('.rs') && x !== 'approval.rs')) {
      for (const m of readFileSync(join(KIT, dir, f), 'utf8').matchAll(/"kind": "([a-z-]+)"/g)) kinds.add(m[1]);
    }
  }
  assert.deepEqual([...kinds].sort(), ['checkpoint', 'exported', 'finalized', 'plan-checked', 'psbts-written']);
  for (const kind of kinds) {
    const [what, tone] = eventText({ kind, ok: true });
    assert.notEqual(tone, 'warn', kind);
    assert.doesNotMatch(what, /-/, `${kind} read as a sentence`);
  }
  assert.deepEqual(eventText({ kind: 'plan-checked', ok: false, step: 'psbt', failed: [] }).slice(0, 2), ['plan refused', 'bad']);
  assert.equal(eventText({ kind: 'something-new' })[1], 'warn', 'an event the window does not know is shown as such');
  const code = readFileSync(join(UI, 'app.js'), 'utf8') + readFileSync(join(UI, 'personal.js'), 'utf8');
  const named = new Set();
  for (const m of code.matchAll(/(?:icon|head|metric)\('([a-z0-9-]+)'/g)) named.add(m[1]);
  for (const m of code.matchAll(/\['[a-z]+', '[^']+', '([a-z0-9-]+)'\]/g)) named.add(m[1]);
  for (const m of code.matchAll(/(?:good|bad|warn|info): '([a-z0-9-]+)'/g)) named.add(m[1]);
  assert.ok(named.size > 20, `${named.size} icons named`);
  for (const n of named) assert.ok(ICONS[n], `icon ${n} is drawn`);
  assert.doesNotMatch(code, /style:|\.style\b|setAttribute\('style'/, 'the CSP allows no style attribute');
  assert.doesNotMatch(code, /innerHTML|outerHTML|insertAdjacentHTML/, 'no text is read as HTML');
  for (const f of ['app.js', 'personal.js', 'app.css', 'index.html']) assert.doesNotMatch(readFileSync(join(UI, f), 'utf8'), new RegExp(String.fromCodePoint(0x2014)), f);
});

test('INVERSE: every kind of warning a plan carries reads in the custodian window as a titled sentence, and one it does not know is named', () => {
  // The kinds bmk-plan writes in a plan's warnings (Plan::to_value_with).
  const lib = readFileSync(join(KIT, 'crates/bmk-plan/src/lib.rs'), 'utf8');
  const kinds = [...lib.matchAll(/json!\(\{ "([a-z_]+)": \{/g)].map((m) => m[1]).sort();
  // Corrected in 0.1.3: bmk-plan writes a fourth kind since the funds lot of the third audit,
  // cut_by_signature_operations (crates/bmk-plan/src/lib.rs, to_value_with), which the window draws
  // (app.js planWarning; its sentence held by fix3-funds.test.mjs).
  // The external audit of 2026-12-16 (BMK-PLAN-10, BMK-PLAN-11) added fee_large_share and shows_key_of_kept.
  assert.deepEqual(kinds, ['cut_by_signature_operations', 'cut_by_weight', 'fee_large_share', 'first_sat_to_fee', 'links_clusters', 'shows_key_of_kept']);
  const samples = {
    links_clusters: { transaction: 0, clusters: ['salary', 'savings'] },
    cut_by_weight: { transactions: [0, 1, 2], max_weight: 400000 },
    cut_by_signature_operations: { transactions: [0, 1], max_sigops: 2500 },
    first_sat_to_fee: { transaction: 1, outpoints: ['aa:0'] },
    fee_large_share: { transaction: 0, fee_sats: 20000, moved_sats: 21000 },
    shows_key_of_kept: { transaction: 0, outpoints: ['bb:1'] },
  };
  assert.deepEqual(planWarning({ cut_by_weight: samples.cut_by_weight }), ['Several transactions', 'Transactions 1 to 3: one transaction for these outputs would weigh more than the 400,000 weight units a node relays, so the plan makes 3, each signed and broadcast on its own.']);
  assert.deepEqual(planWarning({ first_sat_to_fee: samples.first_sat_to_fee }), ['A first sat goes to the fee', 'Transaction 2: the fee is large enough that the first sat of aa:0 goes to it; an inscription or a rune on that sat would be lost.']);
  assert.match(planWarning({ links_clusters: samples.links_clusters })[1], /^Transaction 1 spends outputs of salary, savings:/);
  for (const k of kinds) {
    const [title, text] = planWarning({ [k]: samples[k] });
    assert.ok(title && /\.$/.test(text) && !/undefined|\[object/.test(text), k);
  }
  assert.match(planWarning({ something_new: {} })[1], /something_new/, 'a kind the window does not know is named, not dropped');
});

test('DERIVED: the two plan warnings of the external audit (BMK-PLAN-10, 11) read as sentences, and the kit\'s text of them is not said twice', async () => {
  const { planNote } = await import('../ui/plain.js');
  assert.deepEqual(planWarning({ fee_large_share: { transaction: 0, fee_sats: 20000, moved_sats: 21000 } }),
    ['A large share goes to the fee', 'Transaction 1: its fee of 20,000 sats is more than half of the 21,000 sats it moves. Check the fee rate before signing.']);
  assert.match(planWarning({ shows_key_of_kept: { transaction: 1, outpoints: ['bb:1'] } })[1], /^Transaction 2 shows the key of the address that still holds bb:1,/);
  // The plan's warnings also reach the window as the kit's text (bmk-ops lists them): planWarning says them, planNote does not.
  assert.equal(planNote('transaction 0: its fee of 20,000 sats is more than half of the 21,000 sats it moves; check the fee rate before signing'), null);
  assert.equal(planNote('transaction 0 shows the key of the address that still holds bb:1, kept for being small'), null);
  assert.ok(planNote('transaction 0 spends aa:0 and something the window does not know'), 'another text keeps the kit\'s words');
});

// ---- Migrate a wallet: the window's own commands -------------------------------------------------

test('PASSING: a person\'s wallet read by the window\'s own commands gives the vectors\' report and plan, to the byte', async () => {
  const w = await native(server.origin, 'wallet', { network: 'regtest', text: `${vector.descriptors[0]}\n${vector.destination}\n`, files: [] });
  const descriptors = w.result.descriptors.map((d) => d.descriptor);
  assert.equal(descriptors.length, 2);
  assert.deepEqual(w.result.descriptors.map((d) => d.destination), [true, true], 'two ranged wpkh descriptors can receive');
  const scan = await call(server.origin, 'scan', { network: 'regtest', descriptors, facts: vector.facts });
  assert.equal(scan.result.report, vector.report, 'the report of the vectors, to the byte');
  const plan = await call(server.origin, 'plan', { network: 'regtest', report: scan.result.report, facts: vector.facts, descriptors, destination: descriptors[1], fee_rate: vector.plan_args.fee_rate_sat_vb, max_fee: vector.plan_args.max_fee_sats, accept_partial_history: false });
  assert.equal(plan.result.plan, vector.plan.text);
  assert.equal(plan.result.freshness, 'complete history');
});

test('BREAKING: a recovery phrase or a private key is refused and never repeated; a server elsewhere not agreed to, or silent, is refused', async () => {
  const phrase = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
  const a = await native(server.origin, 'wallet', { network: 'regtest', text: phrase, files: [] });
  assert.equal(a.error.kind, 'secret');
  assert.doesNotMatch(JSON.stringify(a), /abandon|absurd/);
  const tprv = 'tprv8ZgxMBicQKsPeDgjzdC36fs6bMjGApWDNLR9erAXMs5skhMv36j9MV5ecvfavji5khqjWaWSFhN3YcCUUdiKH6isR4Pwy3U5y5egddBr16m';
  const b = await native(server.origin, 'wallet', { network: 'regtest', text: '', files: [{ name: 'export.json', text: `{"xprv": "${tprv}"}` }] });
  assert.equal(b.error.kind, 'secret');
  assert.ok(!JSON.stringify(b).includes(tprv.slice(4, 24)), 'not repeated');
  const descriptors = [vector.descriptors[0]];
  const elsewhere = await native(server.origin, 'facts', { network: 'regtest', descriptors, source: { kind: 'esplora', address: 'http://192.0.2.1:3002/api' }, allow_remote: false });
  assert.match(elsewhere.error.message, /not on this machine/);
  const silent = await native(server.origin, 'facts', { network: 'regtest', descriptors, source: { kind: 'esplora', address: 'http://127.0.0.1:1/api' }, allow_remote: false });
  assert.equal(silent.error.kind, 'unreachable', 'a server that does not answer is not a refusal of what it said');
  const unconfirmed = await native(server.origin, 'broadcast', { hex: vector.finalized[0].hex });
  assert.equal(unconfirmed.error.kind, 'usage', 'never sent without the person\'s confirmation');
});

test('NEUTRAL: reading a wallet twice gives the same descriptors, and asks no server', async () => {
  const text = `${vector.descriptors[0]}\n`;
  const a = await native(server.origin, 'wallet', { network: 'regtest', text, files: [] });
  const b = await native(server.origin, 'wallet', { network: 'regtest', text, files: [{ name: 'same.txt', text }] });
  assert.deepEqual(a.result.descriptors, b.result.descriptors, 'the same descriptor pasted and opened is read once');
});

test('INVERSE: a refusal of the window\'s own commands comes back as its kind and message; an unknown one is named', async () => {
  const a = await native(server.origin, 'wallet', { network: 'mainnet', text: 'x', files: [] });
  assert.equal(a.error.kind, 'usage');
  const b = await native(server.origin, 'no_such_command', {});
  assert.match(b.error.message, /no command no_such_command/);
  const r = await native(server.origin, 'addresses', { network: 'regtest', scripts: [JSON.parse(vector.plan.text).transactions[0].outputs[0].script_pubkey] });
  assert.match(r.result[0], /^bcrt1q/, 'the plan\'s new address, from its script');
});

test('DERIVED: the levels the window explains are BIP 362\'s, in its words, and its public servers are https Esplora ones', () => {
  assert.deepEqual(LEVELS.map(([k]) => k).sort(), ['EXPOSED_AT_REST', 'EXPOSED_ON_SPEND', 'NOT_EXPOSED', 'UNDETERMINED']);
  for (const [, name, , meaning] of LEVELS) assert.doesNotMatch(`${name} ${meaning}`, /\bsafe\b|secure|protected|quantum/i);
  assert.match(LEVELS.find(([k]) => k === 'EXPOSED_ON_SPEND')[3], /No exposure found on chain/);
  for (const [net, list] of Object.entries(PUBLIC_SERVERS)) {
    for (const [, url] of list) assert.match(url, /^https:\/\/(mempool\.space|blockstream\.info)\//, net);
  }
  assert.equal(PUBLIC_SERVERS.bitcoin[0][0], 'mempool.space', 'mempool.space first');
});

// ---- Refusals in plain words: a server that does not answer, one elsewhere, a phrase ------------

test('PASSING: a server that does not answer is said in plain words, with what to do, its details kept apart', async () => {
  const r = await native(server.origin, 'facts', { network: 'regtest', descriptors: [vector.descriptors[0]], source: { kind: 'esplora', address: 'http://127.0.0.1:1/api' }, allow_remote: false });
  assert.equal(r.error.kind, 'unreachable', JSON.stringify(r));
  assert.equal(r.error.message, '127.0.0.1 did not answer. Is your server running? Check its address and port, then try again, or choose another server.');
  assert.match(r.error.detail, /^connect 127\.0\.0\.1:1: /, 'the source\'s own words, kept for the details');
});

test('BREAKING: a server elsewhere not agreed to says what to do in the window, and a recovery phrase is refused in whole sentences', async () => {
  const r = await native(server.origin, 'facts', { network: 'regtest', descriptors: [vector.descriptors[0]], source: { kind: 'esplora', address: 'http://192.0.2.1:3002/api' }, allow_remote: false });
  assert.equal(r.error.kind, 'remote');
  assert.equal(r.error.message, '192.0.2.1 is not on this machine: it would see every address of this wallet, and could link them. To read from it anyway, agree that it sees the addresses (the button below); or give the address of a server on this computer.');
  assert.doesNotMatch(r.error.message, /--[a-z]/, 'no option of the command line');
  const phrase = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
  const a = await native(server.origin, 'wallet', { network: 'regtest', text: phrase, files: [] });
  assert.equal(a.error.message, 'The pasted text was not read: it looks like a recovery phrase (12 or more words); only public data are accepted, nothing was parsed, and the text is not repeated here. Nothing of it was kept.');
});

test('NEUTRAL: what a server answered and the kit refuses keeps the server\'s words: it did answer', async () => {
  const http500 = createServer((req, res) => { res.writeHead(500, { 'Content-Type': 'text/plain' }); res.end('the index is rebuilding'); });
  await new Promise((ok) => http500.listen(0, '127.0.0.1', ok));
  try {
    const r = await native(server.origin, 'facts', { network: 'regtest', descriptors: [vector.descriptors[0]], source: { kind: 'esplora', address: `http://127.0.0.1:${http500.address().port}/api` }, allow_remote: false });
    assert.equal(r.error.kind, 'source', JSON.stringify(r));
    // Corrected in 0.1.3: the server's words are kept, apart from the window's sentence (said, which the
    // page folds under "What the server said": serveur.md n° 6 of the third audit); the status in it.
    assert.match(r.error.message, /answered with an error \(HTTP 500\)/);
    assert.doesNotMatch(r.error.message, /the index is rebuilding/);
    assert.equal(r.error.said, 'the index is rebuilding');
    assert.match(r.error.detail, /^GET \/\S+: HTTP 500$/);
  } finally {
    http500.close();
  }
});

test('INVERSE: a transaction the window cannot send names a public server\'s broadcast page, a node of one\'s own an option', async () => {
  const r = await native(server.origin, 'broadcast', { hex: vector.finalized[0].hex, confirmed: true });
  assert.equal(r.error.kind, 'source');
  assert.equal(r.error.message, 'No server was read from in this window: save the transaction, then paste it on a public server\'s broadcast page (mempool.space/tx/push, for one), or send it from a node of your own (bitcoin-cli sendrawtransaction).');
});

test('DERIVED: the broadcast pages are the public servers\' own, regtest has none, and no text of the window asks for a node or names an option of the command line', () => {
  for (const [net, list] of Object.entries(PUBLIC_SERVERS)) {
    const mempool = list.find(([name]) => name === 'mempool.space');
    if (!mempool) {
      assert.equal(PUSH_PAGES[net], undefined, net);
      continue;
    }
    assert.equal(PUSH_PAGES[net], mempool[1].replace(/\/api$/, '/tx/push'), net);
  }
  assert.equal(PUSH_PAGES.regtest, undefined);
  const code = readFileSync(join(UI, 'app.js'), 'utf8') + readFileSync(join(UI, 'personal.js'), 'utf8');
  assert.doesNotMatch(code, /[Oo]n your own node|from your node/, 'a node is an option, never the way');
  const native_ = readFileSync(join(HERE, '..', 'src-tauri', 'src', 'personal.rs'), 'utf8') + readFileSync(join(HERE, '..', 'src-tauri', 'src', 'broadcast.rs'), 'utf8');
  assert.doesNotMatch(native_, /--allow-remote|from your own node/);
});

// ---- The plan's destination and the gap limit (fix-journey) -------------------------------------------

/** The destination the Plan step proposes for these descriptors and the report's outputs. */
function proposed(descriptors, outputs) {
  Object.assign(personal, { network: 'regtest', wallet: { descriptors }, report: { value: { outputs } }, form: null });
  const chosen = form().destination;
  Object.assign(personal, { wallet: null, report: null, form: null });
  return chosen;
}
const single = (checksum, type, path, destination = true) => ({ checksum, type, path, destination });
/** A plain xpub read as the window reads it: four types, receive and change; tr never a destination. */
const plainXpub = () => ['pkh', 'sh-wpkh', 'wpkh', 'tr'].flatMap((t) => ['receive', 'change'].map((path) => single(`${t}-${path}`, t, path, t !== 'tr')));
const on = (descriptors, checksum, value_sats) => ({ source: { input: descriptors.findIndex((d) => d.checksum === checksum) }, value_sats });

test('PASSING: from a plain xpub whose coins are on pkh, the plan proposes pkh on the receive path', () => {
  const list = plainXpub();
  assert.equal(proposed(list, [on(list, 'pkh-change', 50_000), on(list, 'pkh-receive', 10_000)]), 'pkh-receive');
});

test('BREAKING: a descriptor that cannot receive is never proposed, even when it holds the coins', () => {
  // A BIP 44 account read with its origin: only pkh can receive; the coins sit on wpkh and tr of the same key.
  const list = plainXpub().map((d) => ({ ...d, destination: d.type === 'pkh' }));
  assert.equal(proposed(list, [on(list, 'wpkh-receive', 90_000), on(list, 'tr-receive', 80_000)]), 'pkh-receive');
  assert.equal(proposed([single('t', 'tr', 'receive', false)], [{ source: { input: 0 }, value_sats: 1 }]), null, 'nothing to propose');
});

test('NEUTRAL: a wallet with one destination proposes it, whatever the coins, as before', () => {
  const list = [single('t', 'tr', null, false), single('w', 'wpkh', null)];
  assert.equal(proposed(list, [on(list, 't', 82_000)]), 'w');
});

test('INVERSE: coins on wpkh make wpkh proposed; pkh comes first only when the coins cannot tell', () => {
  const list = plainXpub();
  assert.equal(proposed(list, [on(list, 'wpkh-change', 70_000), on(list, 'pkh-receive', 20_000)]), 'wpkh-receive');
  assert.equal(proposed(list, [on(list, 'tr-receive', 70_000)]), 'pkh-receive', 'no coins on a type that can receive: a plain xpub is P2PKH (SLIP-132)');
});

test('DERIVED: the gap limit set on the Chain data step is what the facts and the scan read with, from 1 to 1,000', () => {
  const was = personal.gapLimit;
  try {
    for (const [given, read] of [['20', 20], ['60', 60], ['1', 1], ['1000', 1000]]) {
      personal.gapLimit = given;
      assert.equal(gapLimit(), read);
    }
    for (const given of ['0', '1001', '2.5', '', 'twenty']) {
      personal.gapLimit = given;
      assert.throws(() => gapLimit(), /The gap limit is a whole number from 1 to 1,000\./, given);
    }
  } finally {
    personal.gapLimit = was;
  }
  assert.equal(was, '20', 'twenty by default, as wallets count');
  const code = readFileSync(join(UI, 'personal.js'), 'utf8');
  // Every reading of the chain and every scan of the person's wallet passes it: before and after.
  assert.equal((code.match(/gap_limit: gapLimit\(\)/g) ?? []).length, 4);
  assert.equal((code.match(/native\('facts'/g) ?? []).length, 2);
  assert.equal((code.match(/rpc\('scan'/g) ?? []).length, 2);
});

// ---- The signer's answer as the transaction it finalized (Coldcard, Passport, Sparrow) -----------

const finalizeOn = (origin, answers) => call(origin, 'finalize', { plan: vector.plan.text, transaction: 0, psbt: vector.psbts[0].base64, answers });
const finalizeWith = (answers) => finalizeOn(personalServer.origin, answers);

test('PASSING: a Coldcard\'s -final.txn given to the window\'s finalize gives the plan\'s transaction', async () => {
  assert.equal((await call(personalServer.origin, 'getinfo', {})).result.writes_log, false, 'the person\'s own window keeps no log');
  const r = await finalizeWith([`${vector.finalized[0].hex}\r\n`]);
  assert.equal(r.result?.hex, vector.finalized[0].hex, JSON.stringify(r.error));
  assert.equal(r.result.txid, vector.finalized[0].txid);
  assert.ok(r.result.ignored.every((line) => /^answer 0, input \d: finalized by the signer/.test(line)), r.result.ignored.join('; '));
});

test('BREAKING: another plan\'s transaction given as the answer is refused, saying it is another transaction', async () => {
  const cases = JSON.parse(readFileSync(join(KIT, 'vectors/migration/migration-vectors-1.json'), 'utf8')).cases;
  const other = cases.find((c) => c.id === 'mixed-script-types').finalized[0].hex;
  const r = await finalizeWith([`${other}\r\n`]);
  assert.equal(r.result, undefined);
  assert.match(r.error.message, /answer 0 is not the plan's transaction: the signer returned another transaction/);
  // The custodian's window, which keeps a log, finalizes nothing without the policy (BMK-CUST-11).
  const held = await finalizeOn(server.origin, [`${vector.finalized[0].hex}\r\n`]);
  assert.equal(held.error?.code, -32002, JSON.stringify(held));
  assert.match(held.error.message, /finalize is held to a policy/);
});

test('NEUTRAL: an answer file in UTF-8 reaches the kit as it is, and the published PSBT answer still finalizes', async () => {
  const text = `${vector.answers[0][0]}\n`;
  assert.equal(answerText(new TextEncoder().encode(text)), text);
  const qr = 'UR:CRYPTO-PSBT/1-3/LPADAXCFAXHLCYYNVAJYJTHDDATAOEAXHLAAOE\nB$ZP0300FMUE4KXE\n';
  assert.equal(answerText(new TextEncoder().encode(qr)), qr, 'QR parts, one per line, unchanged');
  const r = await finalizeWith([text]);
  assert.equal(r.result?.hex, vector.finalized[0].hex, JSON.stringify(r.error));
});

test('INVERSE: a binary answer file, PSBT or transaction, reaches the kit as its hex and finalizes', async () => {
  const tx = new Uint8Array(Buffer.from(vector.finalized[0].hex, 'hex'));
  assert.equal(answerText(tx), vector.finalized[0].hex);
  const psbt = new Uint8Array(Buffer.from(vector.answers[0][0], 'base64'));
  assert.ok(answerText(psbt).startsWith('70736274ff'), 'a binary PSBT as its hex');
  for (const bytes of [tx, psbt]) {
    const r = await finalizeWith([answerText(bytes)]);
    assert.equal(r.result?.hex, vector.finalized[0].hex, JSON.stringify(r.error));
  }
});

test('DERIVED: both answer buttons take a .txn and read the file as bytes, and the window says a signed transaction is taken', () => {
  assert.equal(ANSWER_FILES, '.psbt,.txt,.txn');
  const app = readFileSync(join(UI, 'app.js'), 'utf8');
  const personalJs = readFileSync(join(UI, 'personal.js'), 'utf8');
  assert.match(app, /openFile\(`answer-\$\{n\}`, ANSWER_FILES, .*, readAnswerFile\)/);
  assert.match(personalJs, /openFile\(`p-answer-\$\{n\}`, ANSWER_FILES, .*, readAnswerFile\)/);
  assert.doesNotMatch(app + personalJs, /'\.psbt,\.txt'/, 'no answer button left without .txn');
  assert.match(personalJs, /the signed transaction in hex/);
  assert.match(app, /the PSBT or the signed transaction/);
});
