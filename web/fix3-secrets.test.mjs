// Correction of audit 3, lot "secrets": the address-check page through its model (web/model.js), its
// reader of a public Esplora (web/esplora-facts.js) and the module it loads (wasm/pkg, rebuilt).
//
//   node --test web/fix3-secrets.test.mjs
//
//   PASSING   a phrase of each of the ten BIP 39 lists, composed or decomposed, on one line, one word
//             per line, numbered or with ideographic spaces, and a Chinese one without spaces, is
//             refused as a secret;
//   BREAKING  a refused text of more than one word is never kept in the field, named or not; a
//             private key in hexadecimal or as a mini key is refused as a secret and not kept;
//   NEUTRAL   addresses in either case are read as before, a bech32 address kept in lowercase, a
//             base58 one as written, the same address once;
//   INVERSE   twelve unspent outputs are all listed, while the funding transactions read stay eight;
//   DERIVED   the coins the page counts for an address are the confirmed ones the server lists, to the
//             satoshi, whatever their number.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { classify_address, parse_addresses, scan_address_list } from '../wasm/node.js';
import { chainRows, keptInField, pasteIsSecret, pasteLines, readAddress } from './model.js';
import { MAX_FUNDING, esploraFacts } from './esplora-facts.js';
import { mainnetTip } from './fix3-suite-mainnet-tip.mjs';

const PHRASES = JSON.parse(readFileSync(new URL('../crates/bmk-inputs/tests/audit3_secrets/phrases.json', import.meta.url), 'utf8'));
const LISTS = Object.keys(PHRASES);
const ADDRESS = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu';
const TIP = '00000000000000000001aa00000000000000000000000000000000000000beef';
const MAINNET = mainnetTip();

/** How the page answers a paste, as web/app.js's add() computes it: 'secret', a refusal, or 'added'. */
function answer(text) {
  if (pasteIsSecret(text, parse_addresses)) return 'secret';
  const first = pasteLines(text)[0] ?? '';
  return readAddress(first, parse_addresses).refusal ?? 'added';
}

/** The ways a phrase is pasted. */
function pastes(phrase) {
  const words = phrase.split(' ');
  const out = {
    'one line': phrase,
    'one word per line': words.join('\n'),
    numbered: words.map((w, i) => `${i + 1}. ${w}`).join('\n'),
    'ideographic spaces': words.join('　'),
  };
  if (words.every((w) => [...w].length === 1)) out['without spaces'] = words.join('');
  return out;
}

test('PASSING: a phrase of each of the ten lists is refused as a secret, however it is pasted', () => {
  assert.equal(LISTS.length, 10);
  const missed = [];
  for (const list of LISTS) {
    for (const form of ['nfc', 'nfkd']) {
      for (const phrase of PHRASES[list][form] ?? []) {
        for (const [layout, text] of Object.entries(pastes(phrase))) {
          if (answer(text) !== 'secret') missed.push(`${list} (${form}), ${layout}`);
        }
      }
    }
  }
  assert.deepEqual(missed, []);
});

test('BREAKING: a refused text of more than one word, a hexadecimal key and a mini key are never kept in the field', () => {
  // Eleven words: no phrase to the kit, refused as no address, and not kept all the same.
  const eleven = PHRASES.english.nfc[0].split(' ').slice(0, 11).join(' ');
  assert.equal(answer(eleven), 'not_address');
  assert.equal(keptInField(eleven, 0, { not_address: 1 }), '');
  assert.equal(keptInField(`  ${PHRASES.korean.nfc[0]}  `, 0, { secret: 1 }), '');
  // A private key in 64 hexadecimal digits, with or without 0x: the form of a secret.
  const hex = createHash('sha256').update('fix3 page hex key').digest('hex');
  for (const text of [hex, `0x${hex}`, hex.toUpperCase()]) {
    assert.deepEqual(readAddress(text, parse_addresses), { refusal: 'secret' }, text);
    assert.equal(keptInField(text, 0, { secret: 1 }), '');
  }
  // A Casascius mini key: S and 29 base58 characters whose SHA-256 with ? starts with 00.
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let mini = null;
  for (let n = 0; !mini; n += 1) {
    const seed = createHash('sha256').update(`fix3 page mini ${n}`).digest();
    const key = `S${[...seed.subarray(0, 29)].map((b) => alphabet[b % 58]).join('')}`;
    if (createHash('sha256').update(`${key}?`).digest()[0] === 0) mini = key;
  }
  assert.deepEqual(readAddress(mini, parse_addresses), { refusal: 'secret' });
  // One word refused that is no secret stays, to be corrected.
  assert.equal(keptInField(` ${ADDRESS.slice(0, -1)}x `, 0, { not_address: 1 }), `${ADDRESS.slice(0, -1)}x`);
});

test('NEUTRAL: addresses are read as before, a bech32 address in lowercase, a base58 one as written', () => {
  const taproot = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
  for (const [text, address, type] of [
    [ADDRESS, ADDRESS, 'type_p2wpkh'],
    [ADDRESS.toUpperCase(), ADDRESS, 'type_p2wpkh'],
    [taproot.toUpperCase(), taproot, 'type_p2tr'],
    ['bc1pvcc0qsg6egh86shgeu2qzecg0ckj6urd6spd2pgn0vws0lvhmg8qzgqcgw', 'bc1pvcc0qsg6egh86shgeu2qzecg0ckj6urd6spd2pgn0vws0lvhmg8qzgqcgw', 'type_p2tr'],
    ['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', 'type_p2pkh'],
    ['37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf', '37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf', 'type_p2sh'],
  ]) {
    assert.deepEqual(readAddress(text, parse_addresses), { address, type, network: 'bitcoin' }, text);
    assert.equal(answer(text), 'added', text);
    assert.equal(keptInField(text, 1, {}), '');
  }
  // In either case, the same address: one entry of the list.
  assert.equal(readAddress(ADDRESS.toUpperCase(), parse_addresses).address, readAddress(ADDRESS, parse_addresses).address);
});

/** A raw transaction of one input and one output of `value` to `spk`, and its id. */
function funding(n, spk, value) {
  const u32 = (x) => { const b = Buffer.alloc(4); b.writeUInt32LE(x); return b; };
  const u64 = (x) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(x)); return b; };
  const script = Buffer.from(spk, 'hex');
  const raw = Buffer.concat([u32(2), Buffer.from([1]), Buffer.alloc(32, n), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), u64(value), Buffer.from([script.length]), script, u32(0)]);
  const hash = (b) => createHash('sha256').update(b).digest();
  return { hex: raw.toString('hex'), txid: Buffer.from(hash(hash(raw))).reverse().toString('hex') };
}

/** An Esplora that holds `confirmed` unspent outputs of `values` for ADDRESS, and `pending` waiting ones. */
function server(values, pending = 0) {
  const spk = JSON.parse(parse_addresses(ADDRESS, 'bitcoin'))[0].script_pubkey;
  const txs = values.map((v, i) => funding(i + 1, spk, v));
  const waiting = Array.from({ length: pending }, (_, i) => funding(100 + i, spk, 5));
  const status = { confirmed: true, block_height: 800000 };
  const routes = new Map([
    // Since 0.1.3 the reader checks a main-network tip's work and first transaction: a tip a server
    // gave (web/fix3-suite-mainnet-tip.mjs), no longer a made-up one.
    ...Object.entries(MAINNET.routes),
    [`address/${ADDRESS}`, JSON.stringify({ chain_stats: { tx_count: txs.length, spent_txo_count: 0, funded_txo_count: txs.length } })],
    [`address/${ADDRESS}/utxo`, JSON.stringify([
      ...txs.map((t, i) => ({ txid: t.txid, vout: 0, value: values[i], status })),
      ...waiting.map((t) => ({ txid: t.txid, vout: 0, value: 5, status: { confirmed: false } })),
    ])],
    [`address/${ADDRESS}/txs/chain`, '[]'],
  ]);
  for (const t of txs) {
    routes.set(`tx/${t.txid}`, JSON.stringify({ txid: t.txid, status, vin: [{ is_coinbase: false, prevout: { scriptpubkey: `0014${'cd'.repeat(20)}` } }] }));
    routes.set(`tx/${t.txid}/hex`, t.hex);
  }
  const asked = [];
  const fetchFn = async (url) => {
    const path = url.replace('https://esplora.test/api/', '');
    asked.push(path);
    return routes.has(path) ? { ok: true, status: 200, text: async () => routes.get(path) } : { ok: false, status: 404, text: async () => '' };
  };
  return { fetchFn, asked };
}

async function rowOf(values, pending = 0) {
  const entries = JSON.parse(parse_addresses(ADDRESS, 'bitcoin'));
  const { fetchFn, asked } = server(values, pending);
  const facts = await esploraFacts({ fetchFn, base: 'https://esplora.test/api', network: 'bitcoin', entries, readAt: '2026-12-14T00:00:00Z' });
  const text = JSON.stringify(facts);
  const report = JSON.parse(scan_address_list(text, ADDRESS, 'bitcoin'));
  const [row] = chainRows([readAddress(ADDRESS, parse_addresses)], (a) => classify_address(text, a, 'bitcoin'), report, [], null, new Map([[ADDRESS, values.length]]));
  return { facts, row, asked };
}

test('INVERSE: twelve unspent outputs are all listed, while the funding transactions read stay eight', async () => {
  const { facts, row, asked } = await rowOf(Array(12).fill(1000));
  assert.equal(MAX_FUNDING, 8);
  assert.deepEqual([facts.utxos.length, row.outputs, row.value_sats], [12, 12, 12000]);
  // The tip's first transaction, which the reader reads to check the tip since 0.1.3, is no funding.
  assert.equal(asked.filter((p) => /^tx\/[0-9a-f]{64}\/hex$/.test(p) && p !== `tx/${MAINNET.coinbase}/hex`).length, MAX_FUNDING);
  assert.equal(facts.transactions.length, MAX_FUNDING);
  assert.match(facts.source, /Unspent outputs as the server listed them; raw transactions: the funding of at most 8 unspent outputs/);
});

test('DERIVED: the coins counted for an address are the confirmed ones the server lists, to the satoshi, whatever their number', async () => {
  for (const values of [[], [546], [1, 2, 3, 5, 8, 13, 21, 34], Array.from({ length: 30 }, (_, i) => 1000 + i)]) {
    const { facts, row } = await rowOf(values, 2);
    const total = values.reduce((a, b) => a + b, 0);
    assert.equal(facts.utxos.length, values.length, 'the waiting ones are left out');
    assert.equal(facts.utxos.reduce((a, u) => a + u.value_sats, 0), total);
    assert.deepEqual([row.outputs, row.value_sats], [values.length, total]);
  }
});
