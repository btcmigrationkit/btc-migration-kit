// Holes the main network matrix's M6 found in the window (runs/m6-window/README.md, decisions of 14/12),
// in node, without a browser nor the kit, five families for each:
//
//   A (n° 1) a reading never promises a minute: several minutes on a public server, said at step 2 and
//            at step 7, and a file read on this computer said as such;
//   B (n° 3) what a file card takes, before a file is opened, is read whole on as many lines as it needs
//            (step 1's card once ended in "Locker Vault c..."); a file's name keeps one line and its title;
//   C (n° 4) a rate typed puts out the speed chosen at once, and the warning of a rate far from the
//            estimates shows as soon as the rate reads, without drawing the page again (the field keeps
//            its focus);
//   D (n° 5) a waiting transaction that is the migration's own (sent, replaced by Raise the fee, or of a
//            version of the plan made before) is said to be the person's, with the kit's verdict on its
//            replacement; one the window does not know keeps the question it asked;
//   E        a planned output that will not arrive, another version of its transaction having arrived in
//            its place (the recaptured step 7 of M6 read "17318 sats" and two whole txids), has its amount
//            and its txids as the page writes them beside it.
//
// The kit's answers are written here as the kit gives them. A small document stands for the browser's.
//
//   node --test desktop/dev/fix3-m6.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fileCard, state } from '../ui/app.js';
import {
  PERSONAL_PAGES, PUBLIC_SERVERS, WALLET_FILES_HINT, form, ownTxids, p, rateWarnings, readRate, readingFrom, readingNote,
} from '../ui/personal.js';
import { afterCheck, planNote } from '../ui/plain.js';

const UI = join(dirname(fileURLToPath(import.meta.url)), '..', 'ui');

// ---- A small document ------------------------------------------------------------------------------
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
  get textContent() { return this.kids.map((k) => k.textContent).join(' '); }
}
globalThis.Node = Node0;
let drawn = 0;
const root = Object.assign(new Element0('div'), { querySelector: () => null, classList: { add() {}, remove() {} } });
root.replaceChildren = (...kids) => { drawn += 1; root.kids = kids; };
globalThis.document = { createElement: (t) => new Element0(t), createElementNS: (_, t) => new Element0(t), createTextNode: (s) => new Text0(s), getElementById: () => root, body: new Element0('body') };
globalThis.window = { localStorage: { getItem: () => null, setItem() {}, removeItem() {} } };
const all = (nodes) => nodes.flat(Infinity).filter(Boolean).flatMap((n) => [n, ...(n.kids ? all(n.kids) : [])]);
const textOf = (nodes) => nodes.flat(Infinity).filter(Boolean).map((n) => n.textContent).join(' ').replace(/[ \t\n]+/g, ' ');
const find = (nodes, attr, value) => all(nodes).find((n) => n.attrs?.[attr] === value);
const page = (step) => PERSONAL_PAGES[step]();

// ---- The window of a person's migration, as M6 read it ---------------------------------------------
const WALLET = {
  network: 'bitcoin',
  descriptors: [
    { descriptor: 'tr([fa0f807e/86h/0h/0h]xpubA/0/*)#aaaaaaaa', checksum: 'aaaaaaaa', type: 'tr', path: 'receive', ranged: true, destination: false },
    { descriptor: 'wpkh([5a190c70/84h/0h/0h]xpubB/0/*)#bbbbbbbb', checksum: 'bbbbbbbb', type: 'wpkh', path: 'receive', ranged: true, destination: true },
  ],
  notes: [],
};
const MEMPOOL = { kind: 'esplora', address: 'https://mempool.space/api', label: 'mempool.space', agreed: true, remote: true };
const FEES = { server: 'mempool.space', slow: { sat_vb: 0.2, blocks: 144 }, normal: { sat_vb: 0.3, blocks: 6 }, fast: { sat_vb: 1, blocks: 1 } };
const F2 = `4fb40a77d690581c0c6e2128b6adf332ad12ff0934b58f9e2529d6a6151ab212:0`;
const FIRST = 'fbe4daf25faf8e78901fb62816514bad2847bfc97fb001e95f90771334e184cf';
const OTHER = 'cd'.repeat(32);
const coin = { outpoint: F2, script_pubkey: `5120${'ab'.repeat(32)}`, address: 'bc1pfgvny7', value_sats: 17328, level: 'EXPOSED_AT_REST', action: 'MIGRATE', source: { input: 0 } };
function report(tip = 980109) {
  const lv = (n, v, action) => ({ outputs: n, value_sats: v, action });
  const value = {
    facts: { tip: { height: tip, hash: '00'.repeat(32) }, history: 'partial', source: 'Read through a server.' },
    summary: { total: { outputs: 1, value_sats: 17328 }, by_level: { EXPOSED_AT_REST: lv(1, 17328, 'MIGRATE'), UNDETERMINED: lv(0, 0, 'MIGRATE'), EXPOSED_ON_SPEND: lv(0, 0, 'SWEEP_WHEN_SPENDING'), NOT_EXPOSED: lv(0, 0, 'NONE') } },
    outputs: [coin],
    warnings: [],
  };
  return { text: JSON.stringify(value), value };
}
/** A plan of one transaction paying 17,328 sats less `fee` to index 3, at `rate`; `warnings`: what the kit says before signing. */
function plan(txid, fee, rate, warnings = []) {
  const value = {
    format: 'migration-plan/1', digest: txid.slice(0, 1).repeat(64),
    context: { network: 'bitcoin', fee_rate_sat_vb: rate, max_fee_sats: 300, lock_time: 980113, first_fresh_index: 3, destination: 'wpkh([5a190c70/84h/0h/0h]xpubB/0/*)#bbbbbbbb' },
    transactions: [{ txid, inputs: [{ outpoint: F2, script_pubkey: coin.script_pubkey, value_sats: 17328 }], outputs: [{ script_pubkey: `0014${'03'.repeat(20)}`, value_sats: 17328 - fee, index: 3 }], fee_sats: fee, vsize_max: 100 }],
    kept: [],
    warnings: [],
  };
  return { text: JSON.stringify(value), value, freshness: 'server index, partial history, accepted by the user', warnings, addresses: { [`0014${'03'.repeat(20)}`]: 'bc1qqu0h004u3mexxr9cumuvkm93n6nrx6dntt8csn' } };
}
/** What the kit says of a plan's input that `spender`, waiting in the mempool, already spends (bmk-ops migrate.rs spent_in_mempool), with its `verdict`. */
const waitingSaid = (spender, verdict) => `transaction 0 spends ${F2}, which ${spender}, a transaction waiting in the mempool, already spends (as the server said when the facts were read): if that is a payment you made, this plan would replace it at a higher fee and the payment would not happen: wait until it confirms, then read the facts again; if it is this migration's own transaction, still waiting, ${verdict}`;
const REPLACES = 'this plan replaces it (the fee bump): it pays 110 sats, at least the 10 sats of what it replaces plus 10 sats for its own size, at a higher rate, as Bitcoin Core 32.1 asks of a replacement';
const SHORT = 'this plan does not pay enough to replace it: Bitcoin Core 32.1 takes a replacement only if it pays at least 20 sats here (the 10 sats of what it replaces, plus 10 sats for its own size, at a higher rate), and this plan pays 15: make it again at 0.2 sat/vB or more';
const UNKNOWN_FEES = 'this plan replaces it (the fee bump) only if it pays at least the waiting transaction\'s fee plus 10 sats for its own size, at a higher rate (what Bitcoin Core 32.1 asks of a replacement): a smaller raise is refused';

/** The window at `step` of M6's migration on Bitcoin, read through mempool.space at block 980,109, with `extra` set after. */
function at(step, extra = {}) {
  Object.assign(p, {
    step, network: 'bitcoin', text: '', sourceTab: 'public', server: 0, own: { kind: 'esplora', address: '' }, remoteRefused: false,
    gapLimit: '20', minConf: '6', fees: FEES, form: null, plan: null, earlier: [], raising: null, reading: null, psbts: null, answers: {}, pasted: {},
    finalized: {}, sent: {}, confirm: null, after: null, signer: 'bitcoin-core', summary: null,
    wallet: WALLET, facts: '{"facts":1}', report: report(), source: { ...MEMPOOL },
  }, extra);
  for (const k of Object.keys(state.files)) delete state.files[k];
  Object.assign(state, { mode: 'personal', error: null, busy: false, notice: null });
  drawn = 0;
  const f = form();
  Object.assign(f, { fee_rate: '0.3', speed: 'normal', max_fee: '300' });
  return f;
}
/** A rate typed in step 4's field, as the web view gives it: the field's own listener, the page as drawn. */
function type(drawnPage, text) {
  const field = find(drawnPage, 'data-input', 'fee-rate');
  field.on.input({ target: { value: text } });
  return field;
}
const lit = (drawnPage) => all(drawnPage).filter((n) => n.attrs?.['data-speed'] && n.className === 'on').map((n) => n.attrs['data-speed']);
const warningsOf = (drawnPage) => textOf([find(drawnPage, 'data-rate-warnings', '')]);

// ---- A (n° 1): a reading says how long it can take, by where it reads ------------------------------

test('PASSING: step 2 reading through a public server says several minutes, never a minute', () => {
  at('chain', { sourceTab: 'public', report: null, facts: null, source: null });
  state.busy = true;
  const said = textOf(page('chain'));
  assert.match(said, /Reading the chain This can take several minutes on a public server: each address is asked in turn, and every transaction checked against its block\./);
  assert.doesNotMatch(said, /a minute/);
});

test('BREAKING: no reading, from any source, promises a minute', () => {
  for (const where of ['public', 'own', 'file']) assert.doesNotMatch(readingNote(where), /\ba minute\b/, where);
  // The page's own words: the sentence of before is gone from the window.
  assert.doesNotMatch(readFileSync(join(UI, 'personal.js'), 'utf8'), /This can take a minute/);
});

test('NEUTRAL: nothing is said of a reading while none runs', () => {
  at('chain', { sourceTab: 'public', report: null, facts: null, source: null });
  assert.doesNotMatch(textOf(page('chain')), /several minutes|Reading the chain/);
  at('migrate-after', { plan: plan(FIRST, 10, 0.1), sent: { 0: { txid: FIRST, label: 'mempool.space', known: null } } });
  assert.doesNotMatch(textOf(page('migrate-after')), /several minutes|Reading the chain again/);
});

test('INVERSE: step 7 says the same of mempool.space, and a facts file read on this computer', () => {
  at('migrate-after', { plan: plan(FIRST, 10, 0.1), sent: { 0: { txid: FIRST, label: 'mempool.space', known: null } } });
  state.busy = true;
  assert.match(textOf(page('migrate-after')), /Reading the chain again This can take several minutes on a public server: each address is asked in turn/);
  at('migrate-after', { plan: plan(FIRST, 10, 0.1), source: { kind: 'file', label: null } });
  state.busy = true;
  const said = textOf(page('migrate-after'));
  assert.match(said, /Reading the facts after The file is read on this computer: no server is asked\./);
  assert.doesNotMatch(said, /each address is asked/);
});

test('DERIVED: where a reading reads: every public server of every network, one\'s own server, a file', () => {
  for (const [network, servers] of Object.entries(PUBLIC_SERVERS)) {
    for (const [label, address] of servers) {
      at('chain', { network, source: { kind: 'esplora', address, label, agreed: true, remote: true } });
      assert.equal(readingFrom(), 'public', `${network} ${label}`);
    }
  }
  at('chain', { source: { kind: 'electrum', address: '127.0.0.1:50001', label: '127.0.0.1:50001', remote: false } });
  assert.equal(readingFrom(), 'own');
  assert.match(readingNote(readingFrom()), /^This can take a few minutes: each address is asked in turn/);
  at('chain', { source: { kind: 'file', label: null } });
  assert.equal(readingFrom(), 'file');
  assert.equal(readingFrom('public'), 'public', 'step 2\'s tab, while it is the one read, says where');
});

// ---- B (n° 3): what a file card takes is read whole ------------------------------------------------
const CSS = readFileSync(join(UI, 'app.css'), 'utf8');
const rule = (selector) => {
  const at0 = CSS.indexOf(`${selector} {`);
  assert.ok(at0 >= 0, `app.css has ${selector}`);
  return CSS.slice(at0, CSS.indexOf('}', at0));
};
/** The line under each file card's title: what it takes, or the file opened. */
const cardSpans = (drawnPage) => all(drawnPage).filter((n) => /(^| )file( |$)/.test(n.className))
  .flatMap((card) => card.kids.filter((k) => k.className === 'what').flatMap((w) => w.kids.filter((k) => k.tag === 'span')));

test('PASSING: step 1\'s card says every file it takes, whole, on as many lines as it needs', () => {
  at('wallet', { report: null, facts: null, source: null });
  const hint = all(page('wallet')).find((n) => n.attrs?.['data-hint'] === 'wallet-files');
  assert.equal(hint.className, 'hint');
  assert.equal(hint.textContent, WALLET_FILES_HINT);
  assert.match(WALLET_FILES_HINT, /NGRAVE ZERO, Locker Vault\), or an address list$/, 'its last words, which the window once cut');
  assert.match(rule('.file .what span.hint'), /white-space: normal;/);
});

test('BREAKING: a word longer than the card, such as a file name without a space, is broken, never pushed past its edge', () => {
  const r = rule('.file .what span.hint');
  assert.match(r, /overflow-wrap: anywhere;/);
  assert.match(r, /overflow: visible;/);
  assert.doesNotMatch(r, /nowrap|ellipsis;/);
});

test('NEUTRAL: an opened file keeps its name on one line, its whole name in its title', () => {
  assert.match(rule('.file .what span'), /text-overflow: ellipsis; white-space: nowrap;/);
  at('wallet', { report: null, facts: null, source: null });
  state.files['wallet-file-0'] = { name: 'a-long-coldcard-export-of-the-wallet-of-the-proof.json', text: '{}' };
  const span = all(page('wallet')).find((n) => n.tag === 'span' && n.attrs?.title === 'a-long-coldcard-export-of-the-wallet-of-the-proof.json');
  assert.ok(span, 'the name and its title');
  assert.notEqual(span.className, 'hint');
});

test('INVERSE: every other file card of the window says what it takes the same way, and its name once opened', () => {
  const before = fileCard('p-facts-after', 'Facts after', 'Read again once the transaction confirmed', '.json');
  const hint = all([before]).find((n) => n.className === 'hint');
  assert.equal(hint.textContent, 'Read again once the transaction confirmed');
  state.files['p-facts-after'] = { name: 'facts-after.json', text: '{}' };
  const opened = fileCard('p-facts-after', 'Facts after', 'Read again once the transaction confirmed', '.json');
  assert.equal(all([opened]).find((n) => n.attrs?.title === 'facts-after.json')?.textContent, 'facts-after.json');
  assert.equal(all([opened]).some((n) => n.className === 'hint'), false);
  delete state.files['p-facts-after'];
});

test('DERIVED: no file card of a person\'s steps cuts what it takes: each says it as a hint, or names its file', () => {
  const pages = [];
  at('wallet', { report: null, facts: null, source: null });
  pages.push(page('wallet'));
  at('chain', { sourceTab: 'file', report: null, facts: null, source: null });
  pages.push(page('chain'));
  const f = at('migrate-plan');
  f.per_cluster = true;
  pages.push(page('migrate-plan'));
  at('migrate-after', { plan: plan(FIRST, 10, 0.1), source: { kind: 'file', label: null } });
  pages.push(page('migrate-after'));
  const spans = pages.flatMap(cardSpans);
  assert.ok(spans.length >= 4, 'a card on each of the four pages');
  for (const s of spans) assert.ok(s.className === 'hint' || s.attrs.title, `"${s.textContent}" is cut`);
});

// ---- C (n° 4): a rate typed is said at once ---------------------------------------------------------

test('PASSING: 0.1 typed puts out Normal and says Below the slow estimate at once, the page not drawn again', () => {
  at('migrate-plan');
  const drawnPage = page('migrate-plan');
  assert.deepEqual(lit(drawnPage), ['normal']);
  assert.equal(warningsOf(drawnPage), '');
  const field = type(drawnPage, '0.1');
  assert.deepEqual(lit(drawnPage), []);
  assert.match(warningsOf(drawnPage), /Below the slow estimate mempool\.space expects about 0\.2 sat\/vB to confirm within a day: at 0\.1, the transaction may wait for days\. If it does, Raise the fee replaces it\./);
  assert.equal(drawn, 0, 'the page is not drawn again: the field keeps its focus');
  assert.equal(find(drawnPage, 'data-input', 'fee-rate'), field, 'the same field, as typed in');
  assert.equal(p.form.fee_rate, '0.1');
  assert.equal(p.form.speed, null);
});

test('BREAKING: a text that is no rate lights no speed and warns of nothing, and is still refused as a rate', () => {
  at('migrate-plan');
  const drawnPage = page('migrate-plan');
  for (const text of ['01', '0,,1', 'abc', '0.']) {
    type(drawnPage, text);
    assert.deepEqual(lit(drawnPage), [], text);
    assert.equal(warningsOf(drawnPage), '', text);
    assert.throws(() => readRate(text), /Give a fee rate|starts with a zero/, text);
  }
  assert.deepEqual(rateWarnings(FEES, null), []);
});

test('NEUTRAL: a rate between the estimates warns of nothing, keeps the plan made and the text as typed', () => {
  const made = plan(FIRST, 10, 0.3);
  at('migrate-plan', { plan: made });
  const drawnPage = page('migrate-plan');
  type(drawnPage, '0.5');
  assert.equal(warningsOf(drawnPage), '');
  assert.deepEqual(lit(drawnPage), []);
  assert.equal(p.plan, made, 'typing does not throw the plan away: Make the plan does');
  assert.equal(p.form.fee_rate, '0.5');
  assert.equal(drawn, 0);
});

test('INVERSE: the rate of an estimate lights its speed alone; twice the fast one is said too; a speed chosen draws the page', () => {
  at('migrate-plan');
  const drawnPage = page('migrate-plan');
  type(drawnPage, '0.2');
  assert.deepEqual(lit(drawnPage), ['slow']);
  assert.equal(warningsOf(drawnPage), '');
  type(drawnPage, '3');
  assert.deepEqual(lit(drawnPage), []);
  assert.match(warningsOf(drawnPage), /More than twice the fast estimate mempool\.space expects about 1 sat\/vB for the next blocks: at 3, you would pay more than needed\./);
  type(drawnPage, '0.1');
  assert.doesNotMatch(warningsOf(drawnPage), /More than twice/, 'a warning goes when its rate goes');
  find(drawnPage, 'data-speed', 'fast').on.click();
  assert.equal(drawn, 1, 'a speed chosen is a choice of the page: drawn again');
  assert.equal(p.form.fee_rate, '1');
});

test('DERIVED: what a rate typed says at once is what the page says when it is drawn with that rate', () => {
  for (const text of ['0.1', '0.15', '0.3', '2', '2.5', '12']) {
    at('migrate-plan');
    const typedPage = page('migrate-plan');
    type(typedPage, text);
    const drawnAgain = page('migrate-plan');
    assert.equal(warningsOf(typedPage), warningsOf(drawnAgain), text);
    assert.deepEqual(lit(typedPage), lit(drawnAgain), text);
  }
});

// ---- D (n° 5): the person's own waiting transaction is said to be theirs ---------------------------

/** Step 4 after Raise the fee of FIRST, sent at 0.1: the plan made again at 1.1, what the kit said with it. */
function raised(verdict = REPLACES, extra = {}) {
  at('migrate-plan', {
    plan: plan('7'.repeat(64), 110, 1.1, [waitingSaid(FIRST, verdict)]),
    earlier: [{ ...plan(FIRST, 10, 0.1), sent: { 0: { txid: FIRST, label: 'mempool.space', known: null } }, report: report() }],
    raising: { mode: 'replace', from: 0.1, to: 1.1, floor: 0.1, txids: [FIRST], block: 980113 },
    ...extra,
  });
  return page('migrate-plan');
}
const noteOf = (drawnPage) => find(drawnPage, 'data-banner', 'plan-note');

test('PASSING: the raise of a transaction sent says it is the person\'s, and that this plan replaces it', () => {
  const note = noteOf(raised());
  const said = textOf([note]);
  assert.match(said, /This plan replaces your transaction/);
  assert.match(said, /Your transaction fbe4daf25f…1334e184cf still waits for a block, and transaction 1 of this plan spends the same output \(4fb40a77d690581c0c6e2128b6adf332ad12ff0934b58f9e2529d6a6151ab212:0\)\. This plan replaces it \(the fee bump\): it pays 110 sats, at least the 10 sats of what it replaces plus 10 sats for its own size, at a higher rate, as Bitcoin Core 32\.1 asks of a replacement\./);
  assert.doesNotMatch(said, /a payment you made/);
  assert.match(all([note]).find((n) => /banner/.test(n.className))?.className ?? '', /info/, 'expected, not a warning');
});

test('BREAKING: a raise the kit says pays too little warns, with the rate that would do, and promises nothing', () => {
  const said = textOf([noteOf(raised(SHORT))]);
  assert.match(said, /Your transaction still waits/);
  assert.match(said, /This plan does not pay enough to replace it: .*make it again at 0\.2 sat\/vB or more\./);
  assert.doesNotMatch(said, /This plan replaces your transaction|a payment you made/);
  const [title, , kind] = planNote(waitingSaid(FIRST, UNKNOWN_FEES), [FIRST]);
  assert.equal(title, 'Your transaction still waits', 'a replacement the kit makes conditional is not promised');
  assert.equal(kind, 'warn');
});

test('NEUTRAL: a waiting transaction the window does not know keeps the question it asked, word for word', () => {
  const unknown = waitingSaid(OTHER, REPLACES);
  assert.deepEqual(planNote(unknown, [FIRST]), planNote(unknown));
  const said = textOf([noteOf(raised(REPLACES, { plan: plan('7'.repeat(64), 110, 1.1, [unknown]) }))]);
  assert.match(said, /A transaction waiting already spends this/);
  assert.match(said, /If it is a payment you made, this plan would replace it at a higher fee and the payment would not happen/);
});

test('INVERSE: the transaction is known as the person\'s from each side: sent, replaced, or of a plan made before', () => {
  const sentOnly = { raising: null, earlier: [], sent: { 0: { txid: FIRST, label: 'mempool.space', known: null } } };
  at('migrate-plan', sentOnly);
  assert.deepEqual(ownTxids(), [FIRST]);
  at('migrate-plan', { raising: { mode: 'replace', from: 0.1, to: 1.1, floor: 0.1, txids: [FIRST], block: 980113 } });
  assert.deepEqual(ownTxids(), [FIRST]);
  // Read from facts files and sent elsewhere: the window sent nothing, and its plan before names the txid.
  at('migrate-plan', { source: { kind: 'file', label: null }, earlier: [{ ...plan(FIRST, 10, 0.1), sent: {}, report: report() }], raising: { mode: 'replace', from: 0.1, to: 1.1, floor: 0.1, txids: [], block: null } });
  assert.deepEqual(ownTxids(), [FIRST]);
  assert.equal(planNote(waitingSaid(FIRST, REPLACES), ownTxids())[0], 'This plan replaces your transaction');
});

test('DERIVED: the person\'s own transactions once each, and the kit\'s numbers kept as it said them', () => {
  at('migrate-plan', {
    sent: { 0: { txid: OTHER, label: 'mempool.space', known: null } },
    earlier: [{ ...plan(FIRST, 10, 0.1), sent: { 0: { txid: FIRST, label: 'mempool.space', known: null } }, report: report() }],
    raising: { mode: 'replace', from: 0.1, to: 1.1, floor: 0.1, txids: [FIRST], block: 980113 },
  });
  const mine = ownTxids();
  assert.deepEqual([...mine].sort(), [FIRST, OTHER].sort());
  assert.equal(new Set(mine).size, mine.length);
  const [, text] = planNote(waitingSaid(FIRST, REPLACES), mine);
  for (const n of ['110 sats', 'the 10 sats of what it replaces', '10 sats for its own size', 'Bitcoin Core 32.1']) assert.ok(text.includes(n), n);
  // Two outputs spent: said in the plural.
  const two = waitingSaid(FIRST, REPLACES).replace(F2, `${F2}, ${'ef'.repeat(32)}:1`);
  assert.match(planNote(two, mine)[1], /spends the same outputs \(/);
});

// ---- E: a planned output that will not arrive, as the page writes amounts and txids ----------------
const SECOND = '7f32af0d57e85fd9bf493fadfca5b200e306bdcabec3564dd19a506b8893eca6';
const F3 = '30a613632f20f93a57a620cbd028a6b2c461a1145ca7b0d350de93c7e42fc561';
const NNBSP = ' ';
/** The line the window (personal.js holdVersions) and the kit (bmk-ops after_versions) write for the first version of M6. */
const REPLACED_LINE = { name: 'a planned output was replaced', ok: true, detail: `${FIRST}:0: 17318 sats, will not arrive: its inputs were spent by ${SECOND}, which replaced it` };

test('PASSING: M6\'s first version that will not arrive reads 17 318 sats and the two txids short, as the page writes them', () => {
  const c = afterCheck(REPLACED_LINE);
  assert.equal(c.name, 'Another version of its transaction arrived in its place');
  assert.equal(c.detail, `fbe4daf25f…1334e184cf:0: 17${NNBSP}318 sats, will not arrive: its inputs were spent by 7f32af0d57…6b8893eca6, which replaced it`);
  assert.equal(c.ok, true);
});

test('BREAKING: a line of another shape keeps the kit\'s words as they are, never half put in form', () => {
  for (const detail of [
    `${FIRST.slice(1)}:0: 17318 sats, will not arrive: its inputs were spent by ${SECOND}, which replaced it`,
    `${FIRST}:0: 17318 sats, will arrive`,
    `${FIRST}: 17318 sats, will not arrive: its inputs were spent by ${SECOND}, which replaced it`,
    '',
  ]) assert.equal(afterCheck({ name: 'a planned output was replaced', ok: true, detail }).detail, detail, detail);
  assert.equal(afterCheck({ name: 'a planned output was replaced', ok: true }).detail, '');
});

test('NEUTRAL: the other lines of M6\'s step 7 keep their forms', () => {
  assert.equal(afterCheck({ name: 'the second report was read at a later tip', ok: true, detail: '980113 then 980122' }).detail, 'Block 980,113, then block 980,122');
  assert.equal(afterCheck({ name: 'a spent output is gone', ok: true, detail: F2 }).detail, F2);
  assert.equal(afterCheck({ name: 'a planned output arrived, script and amount, confirmed enough', ok: true, detail: `${SECOND}:0: 17218 sats, 7 confirmation(s), 6 asked` }).detail,
    `7f32af0d57…6b8893eca6:0: 17${NNBSP}218 sats, 7 of 6 confirmations`);
});

test('INVERSE: the kit\'s own lines of an output that will not arrive read the same way', () => {
  // bmk-plan after.rs: the outputs its transaction spends are gone, and another pays its address, or none.
  const instead = afterCheck({ name: 'a planned output arrived, script and amount, confirmed enough', ok: false, detail: `${FIRST}:0: 17318 sats, will not arrive: the outputs its transaction spends are gone, and ${SECOND} pays this address in its place` });
  assert.equal(instead.detail, `fbe4daf25f…1334e184cf:0: 17${NNBSP}318 sats, will not arrive: the outputs its transaction spends are gone, and 7f32af0d57…6b8893eca6 pays this address in its place`);
  const none = afterCheck({ name: 'a planned output arrived, script and amount, confirmed enough', ok: false, detail: `${FIRST}:0: 17318 sats, will not arrive: the outputs its transaction spends are gone, and it is not at the tip read` });
  assert.equal(none.detail, `fbe4daf25f…1334e184cf:0: 17${NNBSP}318 sats, will not arrive: the outputs its transaction spends are gone, and it is not at the tip read`);
});

test('DERIVED: no amount of a thousand sats or more, nor a whole txid but an old output\'s, is left on step 7 as M6 read it', () => {
  const lines = [
    { name: 'the second report was read at a later tip', ok: true, detail: '980113 then 980122' },
    { name: 'a spent output is gone', ok: true, detail: F2 },
    { name: 'a planned output arrived, script and amount, confirmed enough', ok: true, detail: `${SECOND}:0: 17218 sats, 7 confirmation(s), 6 asked` },
    REPLACED_LINE,
    { ...REPLACED_LINE, detail: `${F3}:1: 1234567 sats, will not arrive: its inputs were spent by ${SECOND}, which replaced it` },
  ].map(afterCheck);
  for (const c of lines) {
    assert.doesNotMatch(c.detail, /\b\d{4,} sats/, c.detail);
    if (c.name !== 'An old output is spent') assert.doesNotMatch(c.detail, /[0-9a-f]{64}/, c.detail);
  }
  assert.match(lines[4].detail, new RegExp(`^30a613632f…c7e42fc561:1: 1${NNBSP}234${NNBSP}567 sats, will not arrive: its inputs were spent by 7f32af0d57…6b8893eca6, which replaced it$`));
});
