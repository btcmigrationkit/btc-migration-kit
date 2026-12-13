// Comprehension audit of the kit's window (2026-12-13), from the seat of an ordinary holder: not a
// developer, no node, afraid of losing the coins. Each case holds one finding of the audit
// (its report, audit-comprehension-2026-12-13, is kept with the owner's audit notes); the
// cases marked RED fail today on purpose and say the change proposed; the others are guards that hold
// today and must keep holding once the RED ones are fixed. Nothing of the product is changed here.
//
//   node --test desktop/dev/audit-ux.test.mjs   (the same binaries as window.test.mjs: bmk-api and
//                                                bmk-custody in BMK_BIN_DIR, bmk-window-native in
//                                                BMK_NATIVE)
//
// The pages are drawn by the window's own code (ui/personal.js, ui/app.js) into a small document of
// this file, from answers of the real kit (the development server in front of bmk-api and of the
// window's own commands); regtest and the migration vectors' test keys only, no public server asked.
//
//   PASSING  read from a complete history, the coins the plan moved read "Exposed on spend" and the
//            report offers no move for them (guard);
//   BREAKING  RED: after a migration read from a public server the report offers to migrate the coins
//            just moved; addresses alone say nothing at step 1 of their dead end at step 4; step 1 does
//            not say where to find the public data; the report's notes speak the kit's code; the plan
//            does not list what it keeps; refusals without the action to take (a fee above the cap, an
//            unsigned answer, another plan's answer, a server busy, a key of another network, a plan
//            opened as a policy); the sign step does not show the address to check on the signer;
//   NEUTRAL   a recovery phrase is still refused before it is read, and never repeated (guard);
//   INVERSE  drawing the chain step asks no server: only the agreement does (guard);
//   DERIVED   every level the window explains is one the kit's report gives (guard); the
//            documentation's answer on kept outputs says what happens on the normal path, the public
//            server (fixed with the site and the guide, lot fix-ux-site-docs); RED: the window's
//            level names are not the site's; "Exposed on spend" is drawn as a warning; refusals name
//            options of the command line; the main buttons carry PSBT, base64, BBQR and Txid unexplained;
//            the plan says a partial history was "accepted by the user", who was asked nothing; the
//            checks after the move name the levels by their code.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { short } from '../ui/app.js';
import { LEVELS, PERSONAL_PAGES, p } from '../ui/personal.js';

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

// ---- The real kit, through the development server -----------------------------------------------
const work = mkdtempSync(join(tmpdir(), 'bmk-audit-ux-'));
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

test('PASSING: read from a complete history, the coins the plan moved read "Exposed on spend" and the report offers no move for them', async () => {
  const after = await scan(c.after.facts);
  at({ report: after, facts: c.after.facts });
  const row = all(PERSONAL_PAGES.report()).find((n) => n.tag === 'tr' && n.textContent.includes(short(NEW_ADDRESS, 14)));
  assert.ok(row, 'the new address has its row');
  assert.match(row.textContent, /Exposed on spend/);
  assert.doesNotMatch(row.textContent, /\bMigrate\b/);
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

// ---- RED: the findings ----------------------------------------------------------------------

// RED (BLOQUANT). Read through a public server (the normal path), every hash-committed output reads
// UNDETERMINED with the action MIGRATE, the coins the plan just moved included: the report offers
// "Plan the migration" again, without end. Proposed: in the report, when the history is partial, an
// UNDETERMINED output with no spend seen reads "Not known (no key seen by mempool.space)" with the
// action "Optional", the plan moves EXPOSED_AT_REST only unless "Also move the outputs a public
// server cannot vouch for" is ticked, and a banner says: "Read through a public server, coins whose
// key was never seen read Not known, even right after a migration. That is expected, not a failure."
test('BREAKING: after a migration read from a public server, the report does not offer to migrate again the coins just moved', async () => {
  const facts = partialOf(c.after.facts);
  const after = await scan(facts);
  at({ report: after, facts });
  const row = all(PERSONAL_PAGES.report()).find((n) => n.tag === 'tr' && n.textContent.includes(short(NEW_ADDRESS, 14)));
  assert.ok(row, 'the new address has its row');
  assert.doesNotMatch(row.textContent, /\bMigrate\b/, `the coins just moved read: ${row.textContent.replace(/\s+/g, ' ')}`);
});

// RED (BLOQUANT). A list of addresses (what the site teaches to paste) gives no address to move to:
// step 1 shows a green "1 descriptor read" and "0 of them can receive", and the person learns at step 4,
// in descriptor words, that nothing can be planned. Proposed, at step 1, a warning: "These addresses
// can be checked, not migrated: to move coins, the kit needs a new address of your wallet. Add your
// wallet's extended public key (xpub, ypub or zpub) or its descriptors."
test('BREAKING: addresses alone say at step 1 that they cannot be migrated, and what to give instead', async () => {
  const w = ok(await native('wallet', { network: NET, text: 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080', files: [] }));
  at({ wallet: w, report: null });
  const page = PERSONAL_PAGES.wallet();
  const said = banners(page).filter((b) => /\b(warn|bad)\b/.test(b.className)).map((b) => b.textContent).join(' ');
  assert.match(said, /extended public key|xpub/i, `step 1 says: ${banners(page).map((b) => b.textContent.replace(/\s+/g, ' ')).join(' | ')}`);
});

// RED (BLOQUANT). The first field asks for "Descriptors, an extended public key (xpub, zpub, tpub...),
// or addresses" and says nowhere where a person finds them. Proposed, under the field, a fold "Where do
// I find it?": "Sparrow: the wallet's Settings (its descriptor). Electrum: Wallet, then Information
// (its master public key). Bitcoin Core: listdescriptors. Coldcard: its generic JSON export. Ledger
// Live, Trezor Suite: the account's advanced details (its xpub). It shows your addresses, never your
// keys." (each wallet's menu names checked before release).
test('BREAKING: the wallet step says where to find the wallet\'s public data', () => {
  at({ wallet: null, report: null });
  assert.match(textOf(PERSONAL_PAGES.wallet()), /Sparrow/);
});

// RED (GENANT). On the normal path the report shows two notes in the kit's own words: "history is
// partial: a hash-committed output with no positive spend count and no matching published key, script
// or leaf is UNDETERMINED, as BIP 362 requires; ..." and "the facts come from a server on another
// machine (esplora, ...): it received 58 script(s) ...". Proposed, in the window: "Read through
// mempool.space, which sees only part of the history: an address whose key was never seen reads Not
// known, not Visible when spent." and "mempool.space received the 58 addresses of this wallet and can
// link them."
test('BREAKING: the notes of a report read from a public server carry no level code and no developer term', async () => {
  const facts = partialOf(c.facts);
  at({ report: await scan(facts), facts });
  const notes = banners(PERSONAL_PAGES.report()).map((b) => b.textContent).join(' ');
  assert.doesNotMatch(notes, /\b(UNDETERMINED|EXPOSED_ON_SPEND|EXPOSED_AT_REST)\b|hash-committed|script\(s\)/, notes.replace(/\s+/g, ' '));
});

// RED (GENANT). Three vocabularies for the same four levels: the site says "Key already visible",
// "Visible when spent", "Not known"; the window "Exposed at rest", "Exposed on spend", "Undetermined";
// the documentation the codes. Proposed: the site's names in the window, the code in small under it.
test('DERIVED: the window names the levels as the site does', () => {
  const site = JSON.parse(readFileSync(join(KIT, 'web/i18n/en.json'), 'utf8')).levels;
  const name = (k) => LEVELS.find(([key]) => key === k)[1];
  assert.deepEqual([name('EXPOSED_AT_REST'), name('EXPOSED_ON_SPEND'), name('UNDETERMINED')], [site.visible_short, site.spend_short, site.unknown_short]);
});

// RED (GENANT). "Exposed on spend", the level a migration aims at, is drawn in the warning colour:
// after a move read from a complete history the new coins wear a yellow tag. The site draws the same
// level in green. Proposed: the "good" tone, with "Hidden until spent" as its meaning.
test('DERIVED: the level the move aims at is not drawn as a warning', () => {
  assert.notEqual(LEVELS.find(([k]) => k === 'EXPOSED_ON_SPEND')[2], 'warn');
});

// RED (GENANT). The plan says "Kept: 2 outputs that stay" and no more; the 800 sats the report marked
// "Migrate" stay behind without a word (the documentation says "every output kept is listed in the
// plan with its reason"). Proposed: a table of the kept outputs, each with its reason: "1,000 sats or
// less: kept so that a move does not spoil an inscription; tick Move outputs of 1,000 sats or less too
// to move it", "Visible when spent: nothing to do now".
test('BREAKING: the plan lists each output it keeps, with its reason', () => {
  at({});
  const shown = textOf(PERSONAL_PAGES['migrate-plan']());
  for (const k of planValue.kept) assert.ok(shown.includes(short(k.outpoint, 10)) || shown.includes(k.outpoint), `${k.outpoint} (${k.reason}) is not listed`);
});

// RED (GENANT). "no plan: transaction 0: a fee of 177500 sats is above the cap of 2000 sats": what to
// change is not said. Proposed: "This transaction would pay 177,500 sats of fee, more than your most
// of 2,000 sats: lower the fee rate, or raise Most fee for one transaction."
test('BREAKING: a fee above the cap says what to change', async () => {
  const r = await rpc('plan', planArgs(before, c.facts, { fee_rate: 1000, max_fee: 2000 }));
  assert.ok(r.error, 'refused');
  assert.match(r.error.message, /lower the fee rate|raise/i, r.error.message);
});

// RED (GENANT). The window shows the kit's refusals as they are, and two name an option of the command
// line: "--fee-rate must be at least 1 sat/vB" (a fee rate of 0 or empty) and "(--prev-txs)" (no
// previous transactions). Proposed: "Give a fee rate of at least 1 sat/vB." and "Open the previous
// transactions (the card above): input 0 needs its transaction 05e0dcde...".
test('DERIVED: no refusal the window shows names an option of the command line', async () => {
  const fee = await rpc('plan', planArgs(before, c.facts, { fee_rate: 0 }));
  const prev = await rpc('psbt', { plan: planned.plan, prev_txs: null, signer: 'coldcard-q' });
  for (const r of [fee, prev]) {
    assert.ok(r.error, 'refused');
    assert.doesNotMatch(r.error.message, /(^|\s|\()--[a-z]/, r.error.message);
  }
});

// RED (GENANT). The likeliest mistake, pasting back the unsigned PSBT (or a signer that did not sign),
// is refused in the interpreter's words: "not finalized: refused: finalized by miniscript, every input
// checked by its interpreter (... Missing pubkey for a pkh/wpkh at index 0 ...)". Proposed: "This
// answer carries no signature: it is the unsigned transaction itself, or the signer did not sign. Sign
// it on your signer, then add what the signer gives back."
test('BREAKING: an answer without signature is refused in plain words that say to sign it on the signer', async () => {
  const ps = ok(await rpc('psbt', { plan: planned.plan, prev_txs: c.prev_txs.join('\n'), signer: 'coldcard-q' }));
  const r = await rpc('finalize', { plan: planned.plan, transaction: 0, psbt: ps.psbts[0].base64, answers: [`${ps.psbts[0].base64}\n`] });
  assert.ok(r.error, 'refused');
  assert.doesNotMatch(r.error.message, /miniscript|interpreter|pkh\/wpkh/, r.error.message);
  assert.match(r.error.message, /sign it on your signer|no signature/i, r.error.message);
});

// RED (GENANT). "not finalized: answer 0 is not the plan's transaction: the signer returned another
// transaction", under "Refused (-32007)": no way out is said. Proposed: "This answer is for another
// transaction. Remove it in step 5, show your signer the code of this plan, and add what it gives
// back." (the code -32007 in Details).
test('BREAKING: an answer for another transaction says how to go on', async () => {
  const ps = ok(await rpc('psbt', { plan: planned.plan, prev_txs: c.prev_txs.join('\n'), signer: 'coldcard-q' }));
  const r = await rpc('finalize', { plan: planned.plan, transaction: 0, psbt: ps.psbts[0].base64, answers: [`${other.answers[0][0]}\n`] });
  assert.equal(r.error?.code, -32007);
  assert.match(r.error.message, /remove it|step 5/i, r.error.message);
});

// RED (GENANT). A server that answers an error (503 busy here; a public server's 429 "too many
// requests" for a large wallet) is shown as "Refused: GET /block-height/0: HTTP 503: busy", without
// "Try again", where a server that does not answer gets plain words and two buttons. Proposed: the
// same treatment: "mempool.space answered with an error (503: busy). Try again in a minute, or choose
// another server." with Try again and Choose another server.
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

// RED (GENANT). A testnet key read with the network left on Bitcoin is refused as "not a base58check
// extended public key", and a regtest address as "an address for another network": the network to
// choose is not named. Proposed: "This key is for a test network (tpub): choose Testnet4, Testnet3,
// Signet or Regtest above." and "This address is for Regtest: choose Regtest above, or give an address
// of Bitcoin."
test('BREAKING: a key or an address of another network names the network to choose', async () => {
  const key = await native('wallet', { network: 'bitcoin', text: 'tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKY', files: [] });
  const address = await native('wallet', { network: 'bitcoin', text: 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080', files: [] });
  assert.match(key.error?.message ?? '', /test ?net|signet|regtest/i, key.error?.message);
  assert.match(address.error?.message ?? '', /regtest/i, address.error?.message);
});

// RED (GENANT). The sign step says "Check on the signer that the address it shows is the new one of
// the plan", but shows no address: the person must remember it from step 4. Proposed, beside the code:
// "Your signer must show: 49,645 sats to bcrt1q7gs4...zy5gv, and 355 sats of fee. If it shows another
// address, stop."
test('BREAKING: the sign step shows the plan\'s new address beside the code, to compare with the signer', async () => {
  at({ psbts: ok(await rpc('psbt', { plan: planned.plan, prev_txs: c.prev_txs.join('\n'), signer: 'coldcard-q' })) });
  const shown = textOf(PERSONAL_PAGES['migrate-sign']());
  assert.ok(shown.includes(NEW_ADDRESS) || shown.includes(short(NEW_ADDRESS, 8)), 'the new address is not on the sign step');
});

// RED (GENANT). The buttons of a person's path speak the format: "Write the PSBT", "Save the PSBT
// (base64)", the tag "BBQR, 1 part", the metric "Txid". Proposed: "Prepare the transaction for your
// signer", "Save the file for the signer", "Animated code, 1 part", "Transaction id".
test('DERIVED: the main buttons of a person\'s path carry no unexplained format name', async () => {
  at({ psbts: ok(await rpc('psbt', { plan: planned.plan, prev_txs: c.prev_txs.join('\n'), signer: 'coldcard-q' })) });
  const shown = [...buttons(PERSONAL_PAGES['migrate-sign']()), ...buttons(PERSONAL_PAGES['migrate-finalize']())];
  assert.deepEqual(shown.filter((b) => /\bPSBT\b|base64|BBQR|\bTxid\b/.test(b)), []);
});

// RED (GENANT). Read through a public server, the plan's banner says "The destination is new by the
// facts' server index, partial history, accepted by the user": the window passes the acceptance
// itself and asked the person nothing. Proposed: "The new address is new as far as mempool.space
// knows: a server can leave a transaction out."
test('DERIVED: the plan never says the person accepted what they were not asked', () => {
  const partial = readFileSync(join(KIT, 'crates/bmk-ops/src/migrate.rs'), 'utf8').match(/FRESH_PARTIAL: &str = "([^"]+)"/)[1];
  at({});
  p.plan = { ...p.plan, freshness: partial };
  assert.doesNotMatch(textOf(PERSONAL_PAGES['migrate-plan']()), /accepted by the user/);
});

// RED (DETAIL made GENANT by its place: the success screen). The checks after the move are the kit's
// lines, codes included: "a kept output did not move and kept its level ... :2: EXPOSED_ON_SPEND".
// Proposed: the window's names ("Visible when spent") and sentences that start with a capital.
test('DERIVED: the checks after the move name the levels as the window does, never by their code', async () => {
  const after = await scan(c.after.facts);
  const result = ok(await rpc('after', { plan: planned.plan, before: before.text, after: after.text, min_confirmations: 1 }));
  at({ after: { report: after, result } });
  assert.doesNotMatch(textOf(PERSONAL_PAGES['migrate-after']()), /\b(EXPOSED_ON_SPEND|EXPOSED_AT_REST|UNDETERMINED)\b/);
});

// RED (GENANT, custodian mode). A plan opened as the policy is refused as "policy refused:
// policy.context: unknown member". Proposed: "This file is a plan, not a policy: open the policy file
// (custody-policy/1) here, and the plan in step 2."
test('BREAKING: a plan opened as the policy says what the file is and which to open', async () => {
  const r = await rpc('custody_policy', { policy: planned.plan, approvals: null });
  assert.ok(r.error, 'refused');
  assert.match(r.error.message, /is a plan|not a policy/i, r.error.message);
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
