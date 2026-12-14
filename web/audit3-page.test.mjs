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

const PHRASES = JSON.parse(readFileSync(new URL('../crates/bmk-inputs/tests/audit3_secrets/phrases.json', import.meta.url), 'utf8'));
/** BIP 84's first receive address. */
const ADDRESS = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu';
const TIP = '00000000000000000001aa00000000000000000000000000000000000000beef';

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

// RED: the page exists in French, Spanish, Italian, Japanese, Korean and Chinese and says in each
// (e1_text) "Never a private key or a recovery phrase: the page refuses them", and (never_1) that it
// "refuses one pasted by mistake without repeating it". A recovery phrase of those languages' own
// BIP 39 list is most often, or always, answered "not a Bitcoin address"; pasted on one line it then
// stays in the field (web/app.js, commit(): `state.typed = ... !state.refusals.secret ? text.trim() : ''`),
// where the page promises (dyn.secret) "It was refused and is not kept".
// Severity: HAUTE (a public statement about security that is false in six of the sixteen languages;
// nothing leaves the page: an unrecognized text is never sent to a server).
// Proposed fix: the wider phrase rule of crates/bmk-inputs/tests/audit3_secrets.rs (letters of any
// script, 3 to 12 per word, and the single characters of the Chinese lists), then a rebuild of
// wasm/pkg; and in commit(), a refused text of more than one word is never kept in the field.
// Vectors: unchanged. API of the three crates: unchanged. The npm module changes (a new version).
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
    ['blocks/tip/hash', TIP],
    [`block/${TIP}`, JSON.stringify({ id: TIP, height: 900000 })],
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

// RED: an address pasted in capitals (BIP 173 lets a QR code carry it so; mempool.space and
// blockstream.info answer for it, HTTP 200, read on 2026-12-14) is read, sent to the server and
// scanned, and the report lists its unspent output; but the report names the address in lowercase
// and chainRows() looks its outputs up by the text as typed. The row gets `outputs: 0`, and the
// card of an address that holds coins says "No coins on it now." (dyn.empty_now), or, when its key
// is visible, "No coins on it now. Do not receive on it again" (dyn.empty_visible); the group then
// drops "Move these coins".
// Severity: HAUTE (the page tells a person that an address holding coins is empty).
// Proposed fix: in web/model.js, chainRows() matches the report's outputs by script (`script_pubkey`
// of the parsed entry) instead of by the address text; or readAddress() keeps the lowercase form of
// a bech32 address. Vectors: unchanged. API of the three crates: unchanged.
test('BREAKING: an address pasted in capitals shows the coins the report lists for it', () => {
  const [row] = rowsFor(ADDRESS.toUpperCase());
  assert.deepEqual([row.outputs, row.value_sats], [1, 123456]);
});

test('NEUTRAL: a public address is not taken for a secret, in either case', () => {
  for (const text of [ADDRESS, ADDRESS.toUpperCase(), '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa']) {
    assert.equal(answer(text), 'added', text);
  }
});

// RED: a valid Taproot address is answered "This looks like a private key or a recovery phrase. It
// was refused and is not kept." The digits of a bech32 address cut it into runs of letters, and the
// kit's phrase rule counts twelve runs of 3 to 8 letters in a row as a phrase whatever separates
// them. This address is the first of the four that crates/bmk-inputs/tests/audit3_addresses.rs
// finds among 300000 Taproot-form addresses of pseudo-random programs (one in 75000).
// Severity: HAUTE (the page, the command line and the window cannot check such an address, and the
// page tells its holder that a public address is a secret).
// Proposed fix: the one written in that test (digits inside a token no longer separate words),
// then a rebuild of wasm/pkg. Vectors: unchanged. API of the three crates: unchanged.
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

// RED: the page reads at most eight unspent outputs of an address (web/esplora-facts.js,
// `.slice(0, MAX_FUNDING)` on the list of unspent outputs itself, not only on the transactions that
// fund them), and nothing on the page says so. For an address with twelve unspent outputs the facts
// hold eight, their `source` sentence says "Unspent outputs as the server listed them", and the card
// says "8 unspent outputs" with the value of eight.
// Severity: MOYENNE (the level is right; the coins at stake are understated, without a word).
// Proposed fix: list every confirmed unspent output the server gives, and keep the limit for the
// funding transactions read (the kit's facts take an unspent output without its transaction); or
// say on the card that only the first eight were read. Vectors: unchanged. API: unchanged.
test('BREAKING: an address with twelve unspent outputs shows twelve, with their value', async () => {
  const entries = JSON.parse(parse_addresses(ADDRESS, 'bitcoin'));
  const spk = entries[0].script_pubkey;
  const other = `0014${'cd'.repeat(20)}`;
  const txs = Array.from({ length: 12 }, (_, i) => funding(i + 1, spk, 1000));
  const status = { confirmed: true, block_height: 800000 };
  const routes = new Map([
    ['blocks/tip/hash', TIP],
    [`block/${TIP}`, JSON.stringify({ id: TIP, height: 900000 })],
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
