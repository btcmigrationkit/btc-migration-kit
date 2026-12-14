// Audit 3, scope "classification": the address-check page, through its own model (web/model.js) and
// the module it loads (wasm/pkg, read here as Node.js reads the npm package).
//
// Phrases: crates/bmk-inputs/tests/audit3_secrets/phrases.json, valid BIP 39 phrases of the ten
// official word lists made from public entropy (test data, they guard nothing).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { classify_address, parse_addresses, scan_address_list } from '../wasm/node.js';
import { chainRows, emptyFacts, groupOf, pasteIsSecret, readAddress } from './model.js';
import { esploraFacts } from './esplora-facts.js';
import { mainnetTip } from './fix3-suite-mainnet-tip.mjs';

const PHRASES = JSON.parse(readFileSync(new URL('../crates/bmk-inputs/tests/audit3_secrets/phrases.json', import.meta.url), 'utf8'));
/** BIP 84's first receive address. */
const ADDRESS = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu';
const TIP = '00000000000000000001aa00000000000000000000000000000000000000beef';
const MAINNET = mainnetTip();

/** How the page answers a paste: the key of its refusal, as web/app.js's add() computes it. */
function answer(text) {
  if (pasteIsSecret(text, parse_addresses)) return 'secret';
  const first = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))[0] ?? '';
  return readAddress(first, parse_addresses).refusal ?? 'added';
}

/** The share of a list's phrases the page names as a secret, pasted on one line and one word per line. */
function named(list) {
  const all = PHRASES[list].nfc;
  const one = all.filter((p) => answer(p) === 'secret').length;
  const lines = all.filter((p) => answer(p.split(' ').join('\n')) === 'secret').length;
  return { one, lines, of: all.length };
}

test('PASSING: a phrase of the English, Portuguese or Czech list is refused as a secret, on one line or one word per line', () => {
  for (const list of ['english', 'portuguese', 'czech']) {
    assert.deepEqual(named(list), { one: 22, lines: 22, of: 22 }, list);
  }
});

// Fixed in 0.1.3: the phrase rule of bmk-inputs (secrets.rs) names the words of every BIP 39 list,
// in wasm/pkg rebuilt; and web/app.js, commit(), never keeps in the field a refused text of more
// than one word (keptInField, web/model.js).
test('BREAKING: a phrase of the list of a language the page is written in is refused as a secret', () => {
  const missed = [];
  for (const list of ['french', 'spanish', 'italian', 'japanese', 'korean', 'simplified-chinese', 'traditional-chinese']) {
    const n = named(list);
    if (n.one !== n.of || n.lines !== n.of) missed.push(`${list}: ${n.one} of ${n.of} named on one line, ${n.lines} of ${n.of} one word per line`);
  }
  assert.deepEqual(missed, []);
});

/** A fetch that answers as an Esplora server holding `utxos` and `txCount` transactions for ADDRESS. */
function esplora({ txCount, spent, utxos }) {
  const routes = new Map([
    // Since 0.1.3 the reader checks a main-network tip's work and first transaction: a tip a server
    // gave (web/fix3-suite-mainnet-tip.mjs), no longer a made-up one.
    ...Object.entries(MAINNET.routes),
    [`address/${ADDRESS}`, JSON.stringify({ chain_stats: { tx_count: txCount, spent_txo_count: spent, funded_txo_count: utxos.length + spent } })],
    [`address/${ADDRESS}/utxo`, JSON.stringify(utxos)],
    [`address/${ADDRESS}/txs/chain`, '[]'],
  ]);
  const asked = [];
  const fetchFn = async (url) => {
    const path = url.replace('https://esplora.test/api/', '');
    asked.push(path);
    return routes.has(path) ? { ok: true, status: 200, text: async () => routes.get(path) } : { ok: false, status: 404, text: async () => '' };
  };
  return { fetchFn, asked };
}

test('DERIVED: whatever an address-indexed server answers about an address never spent, the page never says "Visible when spent"', async () => {
  const entries = JSON.parse(parse_addresses(ADDRESS, 'bitcoin'));
  const { fetchFn, asked } = esplora({ txCount: 0, spent: 0, utxos: [] });
  const facts = await esploraFacts({ fetchFn, base: 'https://esplora.test/api', network: 'bitcoin', entries, readAt: '2026-12-14T00:00:00Z' });
  // BIP 362, "Indexer Blind Spots": such a source cannot establish EXPOSED_ON_SPEND.
  assert.equal(facts.history, 'partial');
  const level = JSON.parse(classify_address(JSON.stringify(facts), ADDRESS, 'bitcoin')).level;
  assert.equal(level, 'UNDETERMINED');
  assert.equal(groupOf(level, false), 'unknown');
  // Only the address read left the page, and nothing else of it.
  assert.deepEqual(asked.filter((p) => p.startsWith('address/')), [`address/${ADDRESS}`, `address/${ADDRESS}/utxo`]);
  // Without the network, the page says the chain must be read, not that the key is hidden.
  assert.equal(groupOf(JSON.parse(classify_address(emptyFacts('bitcoin'), ADDRESS, 'bitcoin')).level, true), 'chain');
});

/** Facts with one unspent output on the script of ADDRESS, and the rows the page makes of `typed`. */
function rowsFor(typed) {
  const item = readAddress(typed, parse_addresses);
  assert.equal(item.refusal, undefined);
  const entries = JSON.parse(parse_addresses(item.address, 'bitcoin'));
  const spk = entries[0].script_pubkey;
  const facts = JSON.stringify({
    format: 'chain-facts/1', network: 'bitcoin', tip: { height: 900000, hash: TIP }, history: 'partial', bip360_active: false,
    utxos: [{ outpoint: `${'ab'.repeat(32)}:0`, script_pubkey: spk, value_sats: 123456, height: 800000 }],
    scripts: [{ script_pubkey: spk, tx_count: 1, spend_count: 0 }],
  });
  // As web/app.js's check() does, call for call.
  const report = JSON.parse(scan_address_list(facts, entries.map((e) => e.address).join('\n'), 'bitcoin'));
  assert.equal(report.outputs.length, 1);
  const txCounts = new Map(entries.map((e) => [e.address, 1]));
  return chainRows([item], (a) => classify_address(facts, a, 'bitcoin'), report, [], null, txCounts);
}

test('INVERSE: an address typed in lowercase shows the coins the report lists for it', () => {
  const [row] = rowsFor(ADDRESS);
  assert.deepEqual([row.outputs, row.value_sats, row.used], [1, 123456, true]);
});

// Fixed in 0.1.3: readAddress() (web/model.js) keeps a bech32 address in lowercase, the form the
// report names it in.
test('BREAKING: an address pasted in capitals shows the coins the report lists for it', () => {
  const [row] = rowsFor(ADDRESS.toUpperCase());
  assert.deepEqual([row.outputs, row.value_sats], [1, 123456]);
});

test('NEUTRAL: a public address is not taken for a secret, in either case', () => {
  for (const text of [ADDRESS, ADDRESS.toUpperCase(), '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa']) {
    assert.equal(answer(text), 'added', text);
  }
});

// Fixed in 0.1.3: digits inside a token no longer separate words (bmk-inputs, secrets.rs), in
// wasm/pkg rebuilt.
test('BREAKING: a valid Taproot address is read as an address, not refused as a secret', () => {
  const address = 'bc1pvcc0qsg6egh86shgeu2qzecg0ckj6urd6spd2pgn0vws0lvhmg8qzgqcgw';
  assert.deepEqual(readAddress(address, parse_addresses), { address, type: 'type_p2tr', network: 'bitcoin' });
});

/** A raw transaction of one input and one output of `value` to `spk`, and its id. */
function funding(n, spk, value) {
  const u32 = (x) => { const b = Buffer.alloc(4); b.writeUInt32LE(x); return b; };
  const u64 = (x) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(x)); return b; };
  const script = Buffer.from(spk, 'hex');
  const raw = Buffer.concat([
    u32(2), Buffer.from([1]), Buffer.alloc(32, n), u32(0), Buffer.from([0]), u32(0xffffffff),
    Buffer.from([1]), u64(value), Buffer.from([script.length]), script, u32(0),
  ]);
  const hash = (b) => createHash('sha256').update(b).digest();
  return { hex: raw.toString('hex'), txid: Buffer.from(hash(hash(raw))).reverse().toString('hex') };
}

// Fixed in 0.1.3: web/esplora-facts.js lists every confirmed unspent output the server gives and
// bounds only the funding transactions it reads.
test('BREAKING: an address with twelve unspent outputs shows twelve, with their value', async () => {
  const entries = JSON.parse(parse_addresses(ADDRESS, 'bitcoin'));
  const spk = entries[0].script_pubkey;
  const other = `0014${'cd'.repeat(20)}`;
  const txs = Array.from({ length: 12 }, (_, i) => funding(i + 1, spk, 1000));
  const status = { confirmed: true, block_height: 800000 };
  const routes = new Map([
    // Since 0.1.3 the reader checks a main-network tip's work and first transaction: a tip a server
    // gave (web/fix3-suite-mainnet-tip.mjs), no longer a made-up one.
    ...Object.entries(MAINNET.routes),
    [`address/${ADDRESS}`, JSON.stringify({ chain_stats: { tx_count: 12, spent_txo_count: 0, funded_txo_count: 12 } })],
    [`address/${ADDRESS}/utxo`, JSON.stringify(txs.map((t) => ({ txid: t.txid, vout: 0, value: 1000, status })))],
    [`address/${ADDRESS}/txs/chain`, '[]'],
  ]);
  for (const t of txs) {
    routes.set(`tx/${t.txid}`, JSON.stringify({ txid: t.txid, status, vin: [{ is_coinbase: false, prevout: { scriptpubkey: other } }] }));
    routes.set(`tx/${t.txid}/hex`, t.hex);
  }
  const fetchFn = async (url) => {
    const path = url.replace('https://esplora.test/api/', '');
    return routes.has(path) ? { ok: true, status: 200, text: async () => routes.get(path) } : { ok: false, status: 404, text: async () => '' };
  };
  const facts = await esploraFacts({ fetchFn, base: 'https://esplora.test/api', network: 'bitcoin', entries, readAt: '2026-12-14T00:00:00Z' });
  const text = JSON.stringify(facts);
  const report = JSON.parse(scan_address_list(text, ADDRESS, 'bitcoin'));
  const [row] = chainRows([readAddress(ADDRESS, parse_addresses)], (a) => classify_address(text, a, 'bitcoin'), report, [], null, new Map([[ADDRESS, 12]]));
  assert.deepEqual([facts.utxos.length, row.outputs, row.value_sats], [12, 12, 12000]);
});
