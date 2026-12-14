// 0.1.4, the window's step 1 and the guide's sections for each signing device
// (docs/guide/find-your-public-data.md): "Where do I find it?" says, one line for each device, where it
// shows its export and what file or code to give, as the guide's section of the same name says; the file
// card's hint names the files and codes those lines open. In node, without a browser nor the kit.
//
//   node --test desktop/dev/fix4-window.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SIGNERS, state } from '../ui/app.js';
import { PERSONAL_PAGES, PUBLIC_DATA_PAGE, WALLET_FILES_HINT, WAYS, p } from '../ui/personal.js';

const KIT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const GUIDE = readFileSync(join(KIT, 'docs/guide/find-your-public-data.md'), 'utf8');
/** The guide's section under `name`, its words on one line. */
const section = (name) => {
  const at = GUIDE.indexOf(`\n## ${name}\n`);
  assert.ok(at >= 0, `the guide has a section ${name}`);
  return GUIDE.slice(at + name.length + 5).split('\n## ')[0].replace(/<!--[\s\S]*?-->/g, '').replace(/\s+/g, ' ');
};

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
  get textContent() { return this.kids.map((k) => k.textContent).join(' '); }
}
globalThis.Node = Node0;
globalThis.document = { createElement: (t) => new Element0(t), createElementNS: (_, t) => new Element0(t), createTextNode: (s) => new Text0(s), getElementById: () => new Element0('div'), body: new Element0('body') };
globalThis.window = { localStorage: { getItem: () => null, setItem() {}, removeItem() {} } };
const all = (nodes) => nodes.flat(Infinity).filter(Boolean).flatMap((n) => [n, ...(n.kids ? all(n.kids) : [])]);
const textOf = (n) => n.textContent.replace(/\s+/g, ' ').trim();

/** Step 1 as drawn, before a wallet is read: its fold's lines by name, and its file card's hint. */
function step1() {
  Object.assign(p, { step: 'wallet', network: 'bitcoin', wallet: null, report: null, facts: null, source: null, plan: null, earlier: [], sent: {}, after: null, text: '' });
  for (const k of Object.keys(state.files)) delete state.files[k];
  const drawn = all(PERSONAL_PAGES.wallet());
  const lines = Object.fromEntries(drawn.filter((n) => n.attrs?.['data-way']).map((n) => [n.attrs['data-way'], textOf(n)]));
  const fold = drawn.find((n) => n.attrs?.['data-fold'] === 'where-to-find');
  const hint = drawn.find((n) => n.attrs?.['data-hint'] === 'wallet-files');
  return { lines, fold: textOf(fold), hint: textOf(hint) };
}

// The guide's devices, and for each the menus its line follows, which the guide writes in bold.
const DEVICES = {
  Coldcard: ['Advanced/Tools', 'Export Wallet', 'Generic JSON'],
  'Keystone 3 Pro': ['Connect Software Wallet', 'Sparrow', 'Show/Export xPub'],
  Passport: ['Manage Account', 'Connect Wallet', 'Sparrow', 'Single-sig', 'microSD', 'QR Code'],
  Jade: ['Options', 'Wallet', 'Export Xpub', 'Native Segwit', 'Taproot', 'Script'],
  SeedSigner: ['Seeds', 'Export xpub', 'Single Sig', 'Native Segwit', 'Taproot', 'Animated (default)', 'Static'],
  Krux: ['Wallet', 'Customize', 'Script Type', 'Extended Public Key', 'XPUB - QR Code'],
  'NGRAVE ZERO': ['Settings', 'Sync', 'LIQUID by NGRAVE'],
};
// The lines of the wallets, as the window said them before this change: kept word for word.
const BEFORE = {
  Sparrow: 'File, Export Wallet..., then Output Descriptor: a text file of the wallet\'s descriptors, with their origin. Open it here, or paste its lines.',
  Electrum: 'Wallet, then Information: the Master Public Key, its Derivation path and its BIP32 root fingerprint. Paste them as [fingerprint/path]zpub..., the path without its m/.',
  'Bitcoin Core': 'Window, then Console: type listdescriptors, and paste the whole answer. Never add true after it: that shows the private keys.',
  'Ledger Wallet, Trezor Suite': 'They show the xpub without the master fingerprint, which is not enough to sign: connect the device to Sparrow (File, New Wallet, Connected Hardware Wallet), then export the descriptor from Sparrow.',
  'Locker Vault': 'Accounts, the account, then Bitcoin watch-only (Sparrow / Nunchuk): paste here the parts of its animated code, one per line, read with a QR reader. Or type its two descriptors with /<0;1>/* in place of their /0/* ending, so that the change addresses are read too.',
};

test('PASSING: step 1 says, one line for each signing device of the guide, where it shows its export and what to give', () => {
  const { lines } = step1();
  for (const [name, menus] of Object.entries(DEVICES)) {
    assert.ok(lines[name], `a line for ${name}`);
    for (const m of menus) assert.ok(lines[name].includes(m), `${name}: ${m}`);
  }
  assert.match(lines.Coldcard, /open coldcard-export\.json here/);
  assert.match(lines['Keystone 3 Pro'], /paste here the parts of its animated code, one per line/);
  assert.match(lines.Passport, /open here the <fingerprint>-sparrow\.json it writes on its card/);
  assert.match(lines.Jade, /Save each code's parts in a text file of its own and open the files here/);
  assert.match(lines.SeedSigner, /save each code's parts in a text file of its own and open the files here/);
  assert.match(lines.Krux, /paste here the key it shows with its origin, \[fingerprint\/path\]xpub\.\.\./);
  assert.match(lines['NGRAVE ZERO'], /paste here the parts of its animated code/);
});

test('BREAKING: each way the guide turns away is named as one not to take, never as the way', () => {
  const { lines } = step1();
  for (const [name, refused, said] of [
    ['Keystone 3 Pro', 'Show/Export xPub', /Not \*\*Show\/Export xPub\*\*/],
    ['Passport', 'QR Code', /Take \*\*microSD\*\*, not \*\*QR Code\*\*/],
    ['SeedSigner', 'Static', /Not \*\*Static\*\*/],
  ]) {
    assert.match(section(name), said, `the guide turns ${refused} away for ${name}`);
    assert.match(lines[name], new RegExp(`Not ${refused.replace(/[/]/g, '\\/')}[.:,]`), `${name} names ${refused} as one not to take`);
    assert.doesNotMatch(lines[name].split(`Not ${refused}`)[0], new RegExp(`\\b${refused.replace(/[/]/g, '\\/')}\\b`), `${name} does not lead to ${refused} first`);
  }
  // A Taproot code alone gives no new address to move to: the devices that export one type at a time ask for Native Segwit.
  for (const name of ['Jade', 'SeedSigner', 'Krux']) assert.match(lines[name], /the Native Segwit one in any case/, name);
});

test('NEUTRAL: the wallets\' lines stay as they were, word for word, and the guide\'s page is named as before', () => {
  const { lines, fold } = step1();
  for (const [name, way] of Object.entries(BEFORE)) assert.equal(lines[name], `${name}: ${way}`, name);
  assert.equal(PUBLIC_DATA_PAGE, 'docs.btcmigrationkit.com/guide/find-your-public-data');
  assert.ok(fold.endsWith(PUBLIC_DATA_PAGE), fold.slice(-120));
  assert.match(fold, /It shows your addresses, never your keys: whoever holds it sees your balance and history, and cannot move a coin\./);
});

test('INVERSE: the file card names every file and code the fold says to open or paste, and the fold every one the card names', () => {
  const { lines, hint } = step1();
  assert.equal(hint, WALLET_FILES_HINT);
  for (const name of ['Coldcard', 'Passport', 'Keystone 3 Pro', 'Jade', 'SeedSigner', 'NGRAVE ZERO', 'Locker Vault', 'Krux', 'Bitcoin Core']) {
    assert.ok(hint.includes(name), `the card names ${name}`);
    assert.ok(lines[name], `and the fold says how for ${name}`);
  }
  assert.match(hint, /an extended public key with its origin \(Krux\)/);
  assert.match(hint, /a text file of an animated code's parts \(Keystone 3 Pro, Jade, SeedSigner, NGRAVE ZERO, Locker Vault\)/);
  assert.match(hint, /or an address list$/);
});

test('DERIVED: each name is a section of the guide, in its order, each menu written there in bold, and no dash a person would not type', () => {
  const names = WAYS.map(([name]) => name);
  const sections = [...GUIDE.matchAll(/^## (.+)$/gm)].map((m) => m[1]);
  for (const name of names) for (const one of name.split(', ').map((n) => (n === 'Ledger Wallet' ? 'Ledger Wallet (formerly Ledger Live)' : n))) assert.ok(sections.includes(one), `${one} is a section of the guide`);
  const devices = names.filter((n) => DEVICES[n]);
  assert.deepEqual(devices, sections.filter((s) => DEVICES[s]), 'the devices in the guide\'s order');
  assert.deepEqual(names.slice(0, devices.length), devices, 'the devices first');
  for (const [name, menus] of Object.entries(DEVICES)) for (const m of menus) assert.ok(section(name).includes(`**${m}**`), `the guide writes ${m} in bold for ${name}`);
  // Every signer the window offers at step 5 has its line here (the two Coldcards under one).
  for (const [, label] of SIGNERS) {
    const name = label.startsWith('Coldcard') ? 'Coldcard' : label;
    assert.ok(names.includes(name), `${label} has a line`);
  }
  for (const [name, way] of WAYS) assert.doesNotMatch(`${name} ${way}`, /\u2014|\u2013/, name);
  assert.doesNotMatch(WALLET_FILES_HINT, /\u2014|\u2013/);
});
