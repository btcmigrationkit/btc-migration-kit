// Comprehension audit of the kit's window (2026-12-13), from the seat of an ordinary holder: not a
// developer, no node, afraid of losing the coins. Each case holds one finding of the audit
// (its report, audit-comprehension-2026-12-13, is kept with the owner's audit notes). The guards
// held before the fix; the findings failed until the lot fix-window corrected the window, and now
// hold what it says (part of scripts/ci.sh, step desktop).
//
//   node --test desktop/dev/audit-ux.test.mjs   (the same binaries as window.test.mjs: bmk-api and
//                                                bmk-custody in BMK_BIN_DIR, bmk-window-native in
//                                                BMK_NATIVE)
//
// The pages are drawn by the window's own code (ui/personal.js, ui/app.js, ui/plain.js) into a small
// document of this file, from answers of the real kit (the development server in front of bmk-api
// and of the window's own commands); regtest and the migration vectors' test keys only, no public
// server asked. A refusal of the kit's API reaches the person as the window's rpc() gives it, in
// plain words (plain.js), drawn by the window's own errorBanner(): the cases read that.
//
//   PASSING  read from a complete history, the coins the plan moved read "Visible when spent" (the
//            site's name of EXPOSED_ON_SPEND) and the report offers no move for them (guard);
//   BREAKING  after a migration read from a public server the report does not offer to migrate the
//            coins just moved; addresses alone say at step 1 that they can be checked, not migrated;
//            step 1 says where to find the public data; the report's notes speak plain words; the
//            plan lists what it keeps, with why; refusals say the action to take (a fee above the
//            cap, an unsigned answer, another plan's answer, a server busy, a key of another network,
//            a plan opened as a policy); the sign step shows the address to check on the signer;
//   NEUTRAL   a recovery phrase is still refused before it is read, and never repeated (guard);
//   INVERSE  drawing the chain step asks no server: only the agreement does (guard);
//   DERIVED   every level the window explains is one the kit's report gives (guard); the
//            documentation's answer on kept outputs says what happens on the normal path, the public
//            server (fixed with the site and the guide, lot fix-ux-site-docs); the window's level
//            names are the site's; "Visible when spent" is not drawn as a warning; no refusal shown
//            names an option of the command line; the main buttons carry no PSBT, base64, BBQR or
//            Txid; the plan never says a partial history was "accepted by the user"; the checks after
//            the move name the levels as the window does.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { errorBanner, short, state } from '../ui/app.js';
import { LEVELS, PERSONAL_PAGES, p } from '../ui/personal.js';
import { plainRefusal } from '../ui/plain.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(HERE, '..', '..');
const BIN = resolve(process.env.BMK_BIN_DIR ?? join(KIT, 'target', 'debug'));
const NATIVE = resolve(process.env.BMK_NATIVE ?? join(KIT, 'desktop', 'src-tauri', 'target', 'debug', 'bmk-window-native'));
for (const b of [join(BIN, 'bmk-api'), NATIVE]) if (!existsSync(b)) throw new Error(`${b} is missing (see window.test.mjs)`);

// ---- A small document: enough for the window's h(), icon() and qrSvg() to draw into -----------------
// Installed after the imports above: app.js draws itself at import only when a document exists.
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
globalThis.document = { createElement: (t) => new Element0(t), createElementNS: (_, t) => new Element0(t), createTextNode: (s) => new Text0(s) };

const all = (nodes) => nodes.flat(Infinity).filter(Boolean).flatMap((n) => [n, ...(n.kids ? all(n.kids) : [])]);
const textOf = (nodes) => nodes.flat(Infinity).filter(Boolean).map((n) => n.textContent).join(' ').replace(/\s+/g, ' ');
const banners = (nodes) => all(nodes).filter((n) => /^banner/.test(n.className ?? ''));
const buttons = (nodes) => all(nodes).filter((n) => n.tag === 'button').map((b) => b.textContent.replace(/\s+/g, ' ').trim());
/** A node's text without what a <details> folds away: what the person reads before opening anything. */
const visible = (n) => (n.tag === 'details' ? '' : n.kids ? n.kids.map(visible).join(' ') : n.textContent).replace(/\s+/g, ' ');

/**
 * What the window shows for a refusal of the kit's API: its rpc() turns the refusal into plain words
 * (plain.js), and errorBanner() draws it on the step's page. Returns what is read at once, and the
 * whole banner, its folded details included.
 */
function windowSays(method, params, error, where = 'personal') {
  state.error = plainRefusal(method, error, params, where);
  try {
    const b = errorBanner();
    return { seen: visible(b), all: b.textContent.replace(/\s+/g, ' '), folded: all([b]).some((n) => n.tag === 'details') };
  } finally {
    state.error = null;
  }
}

// ---- The real kit, through the development server -----------------------------------------------
// Without an audit log, as the person's own window: a server that keeps one writes PSBTs and finalizes
// only under a custodian's policy (BMK-CUST-11), which a person's migration has not.
const work = mkdtempSync(join(tmpdir(), 'bmk-audit-ux-'));
const srv = spawn(process.execPath, [join(HERE, 'serve.mjs'), '--api', join(BIN, 'bmk-api'), '--native', NATIVE], { stdio: ['ignore', 'pipe', 'inherit'] });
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
const rpc = (method, params) => post('/rpc', { jsonrpc: '2.0', id: 1, method, params });
const native = (command, params) => post('/native', { command, params });
const ok = (r) => {
  if (r.error) throw new Error(JSON.stringify(r.error));
  return r.result;
};

const V = JSON.parse(readFileSync(join(KIT, 'vectors/migration/migration-vectors-1.json'), 'utf8'));
const c = V.cases.find((x) => x.id === 'wpkh-at-rest');
const other = V.cases.find((x) => x.id === 'mixed-script-types');
const NET = c.network;
const partialOf = (facts) => JSON.stringify({ ...JSON.parse(facts), history: 'partial', source: 'a public server, history partial (the vectors read as a server reads them)' });
const wallet = ok(await native('wallet', { network: NET, text: `${c.descriptors[0]}\n${c.destination}\n`, files: [] }));
const descriptors = wallet.descriptors.map((d) => d.descriptor);
const scan = async (facts) => {
  const r = ok(await rpc('scan', { network: NET, descriptors, facts }));
  return { text: r.report, value: JSON.parse(r.report) };
};
const planArgs = (report, facts, extra = {}) => ({
  network: NET, report: report.text, facts, descriptors, destination: c.destination,
  fee_rate: c.plan_args.fee_rate_sat_vb, max_fee: c.plan_args.max_fee_sats, per_cluster: false, include_small: false, labels: null, accept_partial_history: false, ...extra,
});
const before = await scan(c.facts);
const planned = ok(await rpc('plan', planArgs(before, c.facts)));
const planValue = JSON.parse(planned.plan);
const scripts = planValue.transactions.flatMap((t) => t.outputs.map((o) => o.script_pubkey));
const addresses = ok(await native('addresses', { network: NET, scripts }));
const NEW_ADDRESS = addresses[0];

/** Sets the window's state for a person's migration, as the steps before leave it. */
function at(extra) {
  Object.assign(p, {
    network: NET, wallet, facts: c.facts, report: before, source: { kind: 'esplora', label: 'mempool.space', address: 'https://mempool.space/api', remote: true, agreed: true },
    form: { destination: wallet.descriptors[1].checksum, fee_rate: '2', max_fee: '10000', per_cluster: false, include_small: false },
    plan: { text: planned.plan, value: planValue, freshness: planned.freshness, warnings: planned.warnings ?? [], addresses: Object.fromEntries(scripts.map((s, i) => [s, addresses[i]])) },
    psbts: null, answers: {}, pasted: {}, finalized: {}, sent: {}, confirm: null, after: null,
  }, extra);
}

// ---- Guards: they hold today ----------------------------------------------------------------

// The guard read "Exposed on spend", the window's name of EXPOSED_ON_SPEND before it took the site's;
// the level is the same, its name is now "Visible when spent".
test('PASSING: read from a complete history, the coins the plan moved read "Visible when spent" and the report offers no move for them', async () => {
  const after = await scan(c.after.facts);
  at({ report: after, facts: c.after.facts });
  assert.equal(after.value.outputs.find((o) => o.address === NEW_ADDRESS)?.level, 'EXPOSED_ON_SPEND');
  const row = all(PERSONAL_PAGES.report()).find((n) => n.tag === 'tr' && n.textContent.includes(short(NEW_ADDRESS, 14)));
  assert.ok(row, 'the new address has its row');
  assert.match(row.textContent, /Visible when spent/);
  assert.doesNotMatch(row.textContent, /\bMigrate\b|\bMove it\b/);
});

test('NEUTRAL: a recovery phrase is still refused before it is read, and never repeated', async () => {
  const phrase = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
  const r = await native('wallet', { network: 'bitcoin', text: phrase, files: [] });
  assert.equal(r.error?.kind, 'secret');
  assert.ok(!r.error.message.includes('abandon'));
});

test('INVERSE: drawing the chain step asks no server: only the agreement does', () => {
  const asked = [];
  const fetch0 = globalThis.fetch;
  globalThis.fetch = (...a) => { asked.push(a[0]); return fetch0(...a); };
  try {
    at({ network: 'bitcoin', report: null, facts: null, source: null, sourceTab: 'public' });
    const page = PERSONAL_PAGES.chain();
    assert.match(textOf(page), /mempool\.space will see the addresses of this wallet/);
    assert.deepEqual(asked, []);
  } finally {
    globalThis.fetch = fetch0;
  }
});

test('DERIVED: every level the window explains is one the kit\'s report gives', () => {
  assert.deepEqual(LEVELS.map(([k]) => k).sort(), Object.keys(before.value.summary.by_level).sort());
});

// ---- The findings, fixed ---------------------------------------------------------------------

// Finding (BLOQUANT), fixed. Read through a public server (the normal path), every hash-committed
// output reads UNDETERMINED with the action MIGRATE, the coins the plan just moved included: the
// report offered "Plan the migration" again, without end. Now, on a partial history, an UNDETERMINED
// output reads "Not known", "no key seen by mempool.space", "Optional"; the plan moves EXPOSED_AT_REST
// only unless "Also move the Not known outputs" is ticked (the API's keep_undetermined); a banner says
// that Not known is expected, even right after a migration.
test('BREAKING: after a migration read from a public server, the report does not offer to migrate again the coins just moved', async () => {
  const facts = partialOf(c.after.facts);
  const after = await scan(facts);
  at({ report: after, facts });
  const row = all(PERSONAL_PAGES.report()).find((n) => n.tag === 'tr' && n.textContent.includes(short(NEW_ADDRESS, 14)));
  assert.ok(row, 'the new address has its row');
  assert.doesNotMatch(row.textContent, /\bMigrate\b/, `the coins just moved read: ${row.textContent.replace(/\s+/g, ' ')}`);
});

// Finding (BLOQUANT), fixed. A list of addresses (what the site teaches to paste) gives no address to
// move to: step 1 showed a green "1 descriptor read" and "0 of them can receive", and the person
// learnt at step 4, in descriptor words, that nothing could be planned. Now step 1 warns: "These
// addresses can be checked, not migrated", and says to add the xpub/zpub with its origin, or the
// descriptors.
test('BREAKING: addresses alone say at step 1 that they cannot be migrated, and what to give instead', async () => {
  const w = ok(await native('wallet', { network: NET, text: 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080', files: [] }));
  at({ wallet: w, report: null });
  const page = PERSONAL_PAGES.wallet();
  const said = banners(page).filter((b) => /\b(warn|bad)\b/.test(b.className)).map((b) => b.textContent).join(' ');
  assert.match(said, /extended public key|xpub/i, `step 1 says: ${banners(page).map((b) => b.textContent.replace(/\s+/g, ' ')).join(' | ')}`);
});

// Finding (BLOQUANT), fixed. The first field asked for "Descriptors, an extended public key (xpub,
// zpub, tpub...), or addresses" and said nowhere where a person finds them. Now a fold "Where do I find
// it?" under the field gives the ways of the guide's page (docs/guide/find-your-public-data.md), each
// checked against its maker's pages, and names that page.
test('BREAKING: the wallet step says where to find the wallet\'s public data', () => {
  at({ wallet: null, report: null });
  assert.match(textOf(PERSONAL_PAGES.wallet()), /Sparrow/);
});

// Finding (GENANT), fixed. On the normal path the report showed two notes in the kit's own words:
// "history is partial: a hash-committed output with no positive spend count ... is UNDETERMINED ..."
// and "the facts come from a server on another machine (esplora, ...): it received 58 script(s) ...".
// Now: "Read through mempool.space, which sees only part of the history: an address whose key was
// never seen reads Not known, not Visible when spent." and "mempool.space received the 58 addresses
// of this wallet, and the other forms of their keys, and can link them."
test('BREAKING: the notes of a report read from a public server carry no level code and no developer term', async () => {
  const facts = partialOf(c.facts);
  at({ report: await scan(facts), facts });
  const notes = banners(PERSONAL_PAGES.report()).map((b) => b.textContent).join(' ');
  assert.doesNotMatch(notes, /\b(UNDETERMINED|EXPOSED_ON_SPEND|EXPOSED_AT_REST)\b|hash-committed|script\(s\)/, notes.replace(/\s+/g, ' '));
});

// Finding (GENANT), fixed. Three vocabularies for the same four levels: the site said "Key already
// visible", "Visible when spent", "Not known"; the window "Exposed at rest", "Exposed on spend",
// "Undetermined"; the documentation the codes. Now the site's names in the window, the code small
// beside them on the report's cards.
test('DERIVED: the window names the levels as the site does', () => {
  const site = JSON.parse(readFileSync(join(KIT, 'web/i18n/en.json'), 'utf8')).levels;
  const name = (k) => LEVELS.find(([key]) => key === k)[1];
  assert.deepEqual([name('EXPOSED_AT_REST'), name('EXPOSED_ON_SPEND'), name('UNDETERMINED')], [site.visible_short, site.spend_short, site.unknown_short]);
});

// Finding (GENANT), fixed. "Exposed on spend", the level a migration aims at, was drawn in the warning
// colour: after a move read from a complete history the new coins wore a yellow tag, where the site
// draws the same level in green. Now "Visible when spent", in the "good" tone.
test('DERIVED: the level the move aims at is not drawn as a warning', () => {
  assert.notEqual(LEVELS.find(([k]) => k === 'EXPOSED_ON_SPEND')[2], 'warn');
});

// Finding (GENANT), fixed. The plan said "Kept: 2 outputs that stay" and no more; the 800 sats the
// report marked "Migrate" stayed behind without a word. Now a table "Kept where they are" lists each
// kept output, its amount and why it stays, with what would move it.
test('BREAKING: the plan lists each output it keeps, with its reason', () => {
  at({});
  const shown = textOf(PERSONAL_PAGES['migrate-plan']());
  for (const k of planValue.kept) assert.ok(shown.includes(short(k.outpoint, 10)) || shown.includes(k.outpoint), `${k.outpoint} (${k.reason}) is not listed`);
});

// Finding (GENANT), fixed. "no plan: transaction 0: a fee of 177500 sats is above the cap of 2000
// sats": what to change was not said. Now: "Transaction 1 of the plan would pay 178,000 sats of fee,
// more than your most of 2,000 sats: lower the fee rate, or raise the most fee for one transaction."
// The fee is the rate times the signed size rounded up to a whole virtual byte (BMK-PLAN-14): 1,000
// sat/vB on 710 weight units at most is 178 vB, 178,000 sats (177,500 before, on 177.5 vB).
const FEE_RATE_ABOVE_THE_CAP_SAT_VB = 1000;
const WEIGHT_UNITS_PER_VBYTE = 4;
/** An amount as the window writes it, a narrow no-break space between groups of digits, as a pattern. */
const amountPattern = (sats) => sats.toLocaleString('en-US').replaceAll(',', '\\s');
test('BREAKING: a fee above the cap says what to change', async () => {
  const args = planArgs(before, c.facts, { fee_rate: FEE_RATE_ABOVE_THE_CAP_SAT_VB, max_fee: 2000 });
  // The same coins to the same address at any rate: the weight of the plan made at the vector's rate.
  const vsizeMax = Math.ceil(planValue.transactions[0].weight_max / WEIGHT_UNITS_PER_VBYTE);
  assert.equal(vsizeMax, planValue.transactions[0].vsize_max);
  const feeSats = FEE_RATE_ABOVE_THE_CAP_SAT_VB * vsizeMax;
  const r = await rpc('plan', args);
  assert.ok(r.error, 'refused');
  const said = windowSays('plan', args, r.error);
  assert.match(said.seen, /lower the fee rate|raise/i, said.seen);
  // Corrected in 0.1.3 (lot suite-b): amounts written with a narrow no-break space between their groups of digits,
  // which `visible` makes one space with the rest of the white space.
  assert.match(said.seen, new RegExp(`${amountPattern(feeSats)} sats of fee, more than your most of 2\\s000 sats`), said.seen);
});

// Finding (GENANT), fixed. The window showed the kit's refusals as they were, and two named an option of
// the command line: "--fee-rate must be at least 1 sat/vB" (a fee rate of 0 or empty) and
// "(--prev-txs)" (no previous transactions). Now: "Give a fee rate of at least 1 sat/vB." and "Open
// the previous transactions (the card above): input 1 of transaction 1 needs its transaction ...";
// the kit's words, folded under Details, name the API's parameters (fee_rate, prev_txs).
test('DERIVED: no refusal the window shows names an option of the command line', async () => {
  const feeArgs = planArgs(before, c.facts, { fee_rate: 0 });
  const prevArgs = { plan: planned.plan, prev_txs: null, signer: 'coldcard-q' };
  const fee = await rpc('plan', feeArgs);
  const prev = await rpc('psbt', prevArgs);
  for (const [method, args, r] of [['plan', feeArgs, fee], ['psbt', prevArgs, prev]]) {
    assert.ok(r.error, 'refused');
    assert.match(r.error.message, /--[a-z]/, 'the kit itself names the option: the window must not');
    const said = windowSays(method, args, r.error);
    assert.doesNotMatch(said.all, /(^|\s|\()--[a-z]/, said.all);
  }
  // 1 sat/vB here; 0.1 once the API takes a decimal rate (lot fix-core-release): the window says the kit's floor.
  assert.match(windowSays('plan', feeArgs, fee.error).seen, /Give a fee rate of at least (0\.)?1 sat\/vB\./);
  assert.match(windowSays('psbt', prevArgs, prev.error).seen, /Open the previous transactions \(the card above\)/);
});

// Finding (GENANT), fixed. The likeliest mistake, pasting back the unsigned PSBT (or a signer that did
// not sign), was refused in the interpreter's words: "not finalized: refused: finalized by miniscript,
// every input checked by its interpreter (... Missing pubkey for a pkh/wpkh at index 0 ...)". Now:
// "This answer carries no signature: it is the unsigned transaction itself. Sign it on your signer,
// then add what the signer gives back."; the interpreter's words folded under Details.
test('BREAKING: an answer without signature is refused in plain words that say to sign it on the signer', async () => {
  const ps = ok(await rpc('psbt', { plan: planned.plan, prev_txs: c.prev_txs.join('\n'), signer: 'coldcard-q' }));
  const args = { plan: planned.plan, transaction: 0, psbt: ps.psbts[0].base64, answers: [`${ps.psbts[0].base64}\n`] };
  const r = await rpc('finalize', args);
  assert.ok(r.error, 'refused');
  const said = windowSays('finalize', args, r.error);
  assert.doesNotMatch(said.seen, /miniscript|interpreter|pkh\/wpkh/, said.seen);
  assert.match(said.seen, /sign it on your signer|no signature/i, said.seen);
  assert.ok(said.folded && said.all.includes('finalized by miniscript'), 'the kit\'s words kept, folded');
});

// Finding (GENANT), fixed. "not finalized: answer 0 is not the plan's transaction: the signer returned
// another transaction", under "Refused (-32007)": no way out was said. Now: "This answer is for another
// transaction. Remove it in step 5, show your signer the code of this plan, and add what it gives
// back.", the code -32007 folded under Details.
test('BREAKING: an answer for another transaction says how to go on', async () => {
  const ps = ok(await rpc('psbt', { plan: planned.plan, prev_txs: c.prev_txs.join('\n'), signer: 'coldcard-q' }));
  const args = { plan: planned.plan, transaction: 0, psbt: ps.psbts[0].base64, answers: [`${other.answers[0][0]}\n`] };
  const r = await rpc('finalize', args);
  assert.equal(r.error?.code, -32007);
  const said = windowSays('finalize', args, r.error);
  assert.match(said.seen, /remove it|step 5/i, said.seen);
  assert.doesNotMatch(said.seen, /-32007/, 'the code is in the details');
  assert.match(said.all, /-32007/);
});

// Finding (GENANT), fixed. A server that answers an error (503 busy here; a public server's 429 "too
// many requests" for a large wallet) was shown as "Refused: GET /block-height/0: HTTP 503: busy",
// without "Try again". Now the window's kind "busy": "127.0.0.1 answered with an error (503: busy) ...
// Try again in a minute, or choose another server.", with the two buttons of a server that does not
// answer.
test('BREAKING: a server that answers an error is said in plain words, with try again', async () => {
  const busy = createServer((req, res) => { res.writeHead(503); res.end('busy'); });
  await new Promise((r) => busy.listen(0, '127.0.0.1', r));
  try {
    const r = await native('facts', { network: NET, descriptors, source: { kind: 'esplora', address: `http://127.0.0.1:${busy.address().port}/api` }, allow_remote: false });
    assert.ok(r.error, 'refused');
    assert.doesNotMatch(r.error.message, /^GET \//, r.error.message);
    assert.match(r.error.message, /try again/i, r.error.message);
  } finally {
    busy.close();
  }
});

// Finding (GENANT), fixed. A testnet key read with the network left on Bitcoin was refused as "not a
// base58check extended public key", and a regtest address as "an address for another network": the
// network to choose was not named. Now: "This key is for a test network (tpub): choose Testnet4,
// Testnet3, Signet or Regtest above." and "This address (...) is for Regtest: choose Regtest above, or
// give an address of Bitcoin."
test('BREAKING: a key or an address of another network names the network to choose', async () => {
  const key = await native('wallet', { network: 'bitcoin', text: 'tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKY', files: [] });
  const address = await native('wallet', { network: 'bitcoin', text: 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080', files: [] });
  assert.match(key.error?.message ?? '', /test ?net|signet|regtest/i, key.error?.message);
  assert.match(address.error?.message ?? '', /regtest/i, address.error?.message);
});

// Finding (GENANT), fixed. The sign step said "Check on the signer that the address it shows is the
// new one of the plan", but showed no address. Now, beside the code: "Your signer must show" each
// amount and new address in full, the fee, and "If it shows another address, stop".
test('BREAKING: the sign step shows the plan\'s new address beside the code, to compare with the signer', async () => {
  at({ psbts: ok(await rpc('psbt', { plan: planned.plan, prev_txs: c.prev_txs.join('\n'), signer: 'coldcard-q' })) });
  const shown = textOf(PERSONAL_PAGES['migrate-sign']());
  assert.ok(shown.includes(NEW_ADDRESS) || shown.includes(short(NEW_ADDRESS, 8)), 'the new address is not on the sign step');
  assert.match(shown, /If it shows another address, stop/);
});

// Finding (GENANT), fixed. The buttons of a person's path spoke the format: "Write the PSBT", "Save the
// PSBT (base64)", the tag "BBQR, 1 part", the metric "Txid". Now "Prepare the transaction for your
// signer", "Save the file for the signer", "Code, 1 part" (or "Animated code, N parts"), "Transaction
// id".
test('DERIVED: the main buttons of a person\'s path carry no unexplained format name', async () => {
  at({ psbts: ok(await rpc('psbt', { plan: planned.plan, prev_txs: c.prev_txs.join('\n'), signer: 'coldcard-q' })) });
  const shown = [...buttons(PERSONAL_PAGES['migrate-sign']()), ...buttons(PERSONAL_PAGES['migrate-finalize']())];
  assert.deepEqual(shown.filter((b) => /\bPSBT\b|base64|BBQR|\bTxid\b/.test(b)), []);
});

// Finding (GENANT), fixed. Read through a public server, the plan's banner said "The destination is new
// by the facts' server index, partial history, accepted by the user": the window passes the acceptance
// itself and asked the person nothing. Now: "The new address is new as far as mempool.space knows: a
// server can leave a transaction out."
test('DERIVED: the plan never says the person accepted what they were not asked', () => {
  const partial = readFileSync(join(KIT, 'crates/bmk-ops/src/migrate.rs'), 'utf8').match(/FRESH_PARTIAL: &str = "([^"]+)"/)[1];
  at({});
  p.plan = { ...p.plan, freshness: partial };
  assert.doesNotMatch(textOf(PERSONAL_PAGES['migrate-plan']()), /accepted by the user/);
});

// Finding (DETAIL made GENANT by its place: the success screen), fixed. The checks after the move were
// the kit's lines, codes included: "a kept output did not move and kept its level ... :2:
// EXPOSED_ON_SPEND". Now sentences that start with a capital, the levels by the window's names.
test('DERIVED: the checks after the move name the levels as the window does, never by their code', async () => {
  const after = await scan(c.after.facts);
  const result = ok(await rpc('after', { plan: planned.plan, before: before.text, after: after.text, min_confirmations: 1 }));
  at({ after: { report: after, result } });
  assert.doesNotMatch(textOf(PERSONAL_PAGES['migrate-after']()), /\b(EXPOSED_ON_SPEND|EXPOSED_AT_REST|UNDETERMINED)\b/);
});

// Finding (GENANT, custodian mode), fixed. A plan opened as the policy was refused as "policy refused:
// policy.context: unknown member". Now: "This file is a plan, not a policy: open the policy file
// (custody-policy/1) here, and the plan in step 2."
test('BREAKING: a plan opened as the policy says what the file is and which to open', async () => {
  const args = { policy: planned.plan, approvals: null };
  const r = await rpc('custody_policy', args);
  assert.ok(r.error, 'refused');
  const said = windowSays('custody_policy', args, r.error, 'custody');
  assert.match(said.seen, /is a plan|not a policy/i, said.seen);
  assert.match(said.seen, /the plan in step 2/);
});

// Finding (GENANT, documentation), fixed. "Why are some outputs kept?" answered "Outputs whose key is
// not shown (EXPOSED_ON_SPEND) stay where they are", which never happens on the normal path: read
// through a public server they are UNDETERMINED and moved (What the levels mean says so). Now the
// answer starts with the public server, where they read Not known (UNDETERMINED) and are moved, then
// your own node in full mode, where they read Visible when spent (EXPOSED_ON_SPEND) and stay.
test('DERIVED: the documentation\'s answer on kept outputs says what happens on the normal path', () => {
  const q = readFileSync(join(KIT, 'docs/guide/questions.md'), 'utf8');
  const answer = q.split('## Why are some outputs kept?')[1].split('\n## ')[0];
  assert.match(answer, /public server/i, answer.trim());
});
