// The third audit's correction (0.1.3), Locker Vault among the signers, in the window: its button on
// the Sign step, what to do with it (it reads a code with its camera, never a file, and answers with a
// code), the way to its public data under "Where do I find it?", and the ten names the same as the
// kit's (crates/bmk-psbt/src/signer.rs). In node, the window's own functions, nothing asked of the kit.
//
//   node --test desktop/dev/fix3-vault.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SIGNERS, VAULT_HOW } from '../ui/app.js';
import { PERSONAL_PAGES, p } from '../ui/personal.js';
import { NAMES, SIGNER_NAMES } from '../../scripts/repo-checks.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = join(HERE, '..', '..');
const read = (path) => readFileSync(join(KIT, path), 'utf8');

// What the window asks of the kit, recorded: nothing should be.
const calls = [];
globalThis.__TAURI__ = { core: { invoke: async (cmd, args) => { calls.push([cmd, args]); throw new Error('not asked here'); } } };

// ---- A small document, as desktop/dev/audit-ux.test.mjs draws into -----------------------------------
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
const buttons = (nodes) => all(nodes).filter((n) => n.tag === 'button').map((b) => b.textContent.replace(/\s+/g, ' ').trim());

/** The Sign step for `signer`, a plan of one transaction written as an animated code of two parts. */
function signStep(signer) {
  Object.assign(p, {
    network: 'bitcoin',
    facts: JSON.stringify({ transactions: [{ txid: '00' }] }),
    plan: { text: '{}', value: { transactions: [{ outputs: [{ value_sats: 59426, script_pubkey: '0014aa' }], fee_sats: 574 }] }, addresses: { '0014aa': 'bc1qexample' } },
    signer,
    psbts: { psbts: [{ base64: 'cHNidP8=', inputs: 3, qr: { kind: 'ur', parts: ['UR:CRYPTO-PSBT/1-2/AEAD', 'UR:CRYPTO-PSBT/2-2/AOAX'] } }] },
    answers: {},
    pasted: {},
    finalized: {},
  });
  return PERSONAL_PAGES['migrate-sign']();
}

/** The signers' names on the command line, as crates/bmk-psbt/src/signer.rs writes them, in its order. */
function rustNames() {
  const source = read('crates/bmk-psbt/src/signer.rs');
  const names = source.split('pub fn name(self)')[1].split('pub fn from_name')[0];
  return [...names.matchAll(/=> "([a-z0-9-]+)"/g)].map((m) => m[1]);
}

const OTHERS = [
  ['coldcard-q', 'Coldcard Q'],
  ['coldcard-mk4', 'Coldcard Mk4'],
  ['keystone-3-pro', 'Keystone 3 Pro'],
  ['passport', 'Passport'],
  ['jade', 'Jade'],
  ['seedsigner', 'SeedSigner'],
  ['krux', 'Krux'],
  ['ngrave-zero', 'NGRAVE ZERO'],
  ['sparrow', 'Sparrow'],
  ['bitcoin-core', 'Bitcoin Core'],
];

// ---- PASSING --------------------------------------------------------------------------------------

test('PASSING: the Sign step offers Locker Vault, and says to show it the code from its Sign tab and to paste its answer\'s parts', () => {
  assert.deepEqual(SIGNERS.at(-1), ['locker-vault', 'Locker Vault']);
  const page = signStep('locker-vault');
  assert.ok(buttons(page).includes('Locker Vault'), buttons(page).join(' | '));
  const text = textOf(page);
  assert.ok(text.includes(VAULT_HOW), text);
  assert.match(VAULT_HOW, /^In Locker Vault, open Sign, then Start QR Scanner, and show it the code until it has read every part/);
  assert.ok(text.includes('Paste its parts below, one per line.'), text);
  assert.deepEqual(calls, []);
});

// ---- BREAKING -------------------------------------------------------------------------------------

test('BREAKING: the window never offers Locker Vault a file, and never writes the first word of its name alone', () => {
  const text = textOf(signStep('locker-vault'));
  assert.doesNotMatch(VAULT_HOW, /save the file|carry it/);
  assert.ok(!text.includes('or save the file and carry it'), text);
  // The repository's own rule (scripts/repo-checks.mjs), read from there, so that this file carries no other spelling.
  for (const file of ['desktop/ui/app.js', 'desktop/ui/personal.js']) {
    assert.doesNotMatch(read(file).replace(SIGNER_NAMES, ''), NAMES, file);
  }
});

// ---- NEUTRAL --------------------------------------------------------------------------------------

test('NEUTRAL: the other signers keep their names, their order and their words on the Sign step', () => {
  // 0.1.4: the NGRAVE ZERO among them, after Krux.
  assert.deepEqual(SIGNERS.slice(0, 10), OTHERS);
  const jade = textOf(signStep('jade'));
  assert.ok(jade.includes('Show the code to Jade until it has read every part, or save the file and carry it.'), jade);
  assert.ok(!jade.includes(VAULT_HOW), jade);
  const core = textOf(signStep('bitcoin-core'));
  assert.ok(!core.includes(VAULT_HOW), core);
});

// ---- INVERSE --------------------------------------------------------------------------------------

test('INVERSE: the window\'s signers are the kit\'s, name for name, both ways', () => {
  const window = SIGNERS.map(([id]) => id);
  const kit = rustNames();
  assert.equal(kit.length, 11, kit.join(' '));
  assert.deepEqual(window, kit);
  for (const name of kit) assert.ok(window.includes(name), name);
  for (const id of window) assert.ok(kit.includes(id), id);
});

// ---- DERIVED --------------------------------------------------------------------------------------

test('DERIVED: "Where do I find it?" leads to Locker Vault\'s watch-only screen as the guide does, and the custodian mode says the same to it', () => {
  Object.assign(p, { wallet: null, report: null, step: 'wallet' });
  const where = all(PERSONAL_PAGES.wallet()).find((n) => n.attrs?.['data-fold'] === 'where-to-find');
  const text = textOf([where]);
  const screen = 'Bitcoin watch-only (Sparrow / Nunchuk)';
  assert.ok(text.includes(`Locker Vault: Accounts, the account, then ${screen}`), text);
  assert.ok(text.includes('/<0;1>/*'), text);
  const guide = read('docs/guide/find-your-public-data.md').split('\n## Locker Vault\n')[1].split('\n## ')[0].replace(/\s+/g, ' ');
  assert.ok(guide.includes(`**Bitcoin watch-only (Sparrow / Nunchuk)**`), guide);
  assert.ok(guide.includes('`/<0;1>/*`'), guide);
  // The custodian mode's Signers step gives Locker Vault the same words.
  assert.match(read('desktop/ui/app.js'), /state\.signer === 'locker-vault' \? VAULT_HOW :/);
});
