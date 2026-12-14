// Correction of audit 3, lot "suite-a", n° 3, at the module's and the page's gates: a BIP 38
// encrypted key (6P..., 58 base58 characters) and an extended private key cut by a line break are
// named as secrets by the WebAssembly module (bmk-inputs, crates/bmk-inputs/src/secrets.rs) and so
// by the page, which then keeps nothing of them in its field.
//
//   node --test web/fix3-suite-keys.test.mjs       (after `node wasm/build.mjs`: the module of 0.1.3)
//
//   PASSING   the module refuses a BIP 38 key and a key cut by a line break as private key material
//   BREAKING  the page names them as secrets, whole or pasted on two lines, keeps nothing in its
//             field, and no refusal repeats them
//   NEUTRAL   addresses are read as before, and an extended public key pasted on two lines is no
//             secret
//   INVERSE   the same key whole on one line or cut on two lines is the same refusal
//   DERIVED   the module's refusal is the fixed text of private key material, never the key's
//
// Data: keys made here from fixed bytes (no real key).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { parse_addresses } from '../wasm/node.js';
import { keptInField, pasteIsSecret, pasteLines, readAddress } from './model.js';

const ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const sha256d = (b) => createHash('sha256').update(createHash('sha256').update(b).digest()).digest();
const ADDRESSES = ['bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr', '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA'];
const REFUSAL = 'contains private key material; only public data are accepted, nothing was parsed, and the text is not repeated here';

/** `payload` and its checksum in base58. */
function base58check(payload) {
  const bytes = Buffer.concat([payload, sha256d(payload).subarray(0, 4)]);
  let n = BigInt(`0x${bytes.toString('hex')}`);
  let out = '';
  while (n > 0n) {
    out = ALPHABET[Number(n % 58n)] + out;
    n /= 58n;
  }
  for (const b of bytes) {
    if (b !== 0) break;
    out = `1${out}`;
  }
  return out;
}

/** A BIP 38 key: 0x01, 0x42 (0x43 by EC multiplication), a flag, four bytes of address hash, 32 bytes. */
function bip38(ec, flag, seed) {
  const key = base58check(Buffer.from([0x01, ec ? 0x43 : 0x42, flag, ...Array(4).fill(seed), ...Array.from({ length: 32 }, (_, i) => (i * seed + 7) & 0xff)]));
  assert.ok(key.startsWith('6P') && key.length === 58, key);
  return key;
}

/** An extended key of `version` (0x0488ade4 xprv, 0x0488b21e xpub), depth 0, its 32 bytes of chain code and 33 of key. */
function extended(version, seed, isPrivate) {
  const v = Buffer.alloc(4);
  v.writeUInt32BE(version);
  const key = isPrivate ? [0, ...Array(32).fill(seed)] : [2, ...Array(32).fill(seed)];
  const text = base58check(Buffer.from([...v, 0, 0, 0, 0, 0, 0, 0, 0, 0, ...Array(32).fill(seed + 1), ...key]));
  assert.equal(text.length, 111, text);
  return text;
}

const KEYS = [bip38(false, 0xe0, 1), bip38(true, 0x20, 2)];
const XPRV = extended(0x0488ade4, 3, true);
const XPUB = extended(0x0488b21e, 3, false);
const cut = (key, at) => `${key.slice(0, at)}\n${key.slice(at)}`;

/** Twelve characters of `key` in a row, if `said` repeats them. */
const repeated = (said, key) => Array.from({ length: Math.max(0, key.length - 11) }, (_, i) => key.slice(i, i + 12)).find((run) => said.includes(run)) ?? null;

const refusal = (text) => {
  try {
    parse_addresses(text, 'bitcoin');
  } catch (e) {
    return String(e?.message ?? e);
  }
  return null;
};

test('PASSING: the module refuses a BIP 38 key and an extended private key cut by a line break as private key material', () => {
  assert.ok(XPRV.startsWith('xprv') && XPUB.startsWith('xpub'));
  for (const text of [...KEYS, cut(XPRV, 30), cut(XPRV, 70), `${ADDRESSES[0]}\n${cut(XPRV, 55)}\n${ADDRESSES[1]}`, cut(KEYS[0], 20)]) {
    const said = refusal(text);
    assert.ok(said && said.includes('private key material'), `${JSON.stringify(text)}: ${said}`);
  }
});

test('BREAKING: the page names them as secrets, whole or pasted on two lines, keeps nothing in its field, repeats nothing', () => {
  for (const key of KEYS) {
    assert.deepEqual(readAddress(key, parse_addresses), { refusal: 'secret' });
    assert.equal(keptInField(key, 0, { secret: 1 }), '', 'a refused secret is not kept to be corrected');
  }
  for (const at of [10, 40, 80, 105]) {
    const paste = cut(XPRV, at);
    assert.equal(pasteLines(paste).length, 2);
    assert.ok(pasteIsSecret(paste, parse_addresses), `cut at ${at}`);
    assert.equal(repeated(refusal(paste) ?? '', XPRV.replace('\n', '')), null);
  }
  for (const key of KEYS) assert.equal(repeated(refusal(key) ?? '', key), null);
});

test('NEUTRAL: addresses are read as before, and an extended public key pasted on two lines is no secret', () => {
  for (const a of ADDRESSES) assert.equal(readAddress(a, parse_addresses).address, a);
  assert.equal(refusal(ADDRESSES.join('\n')), null);
  for (const at of [10, 40, 80, 105]) {
    assert.equal(pasteIsSecret(cut(XPUB, at), parse_addresses), false, `cut at ${at}`);
    assert.notEqual(readAddress(cut(XPUB, at).split('\n')[0], parse_addresses).refusal, 'secret');
  }
});

test('INVERSE: the same key whole on one line or cut on two lines gives the same refusal', () => {
  const whole = refusal(XPRV);
  assert.ok(whole?.includes(REFUSAL), whole);
  for (const at of [4, 50, 100]) {
    const said = refusal(cut(XPRV, at));
    assert.ok(said?.includes(REFUSAL), said);
    assert.deepEqual(readAddress(pasteLines(cut(XPRV, at)).join(' '), parse_addresses), readAddress(XPRV, parse_addresses));
  }
});

test('DERIVED: the module\'s refusal is the fixed text of private key material, never the key', () => {
  for (const text of [...KEYS, cut(XPRV, 60)]) {
    const said = refusal(text);
    assert.ok(said.endsWith(REFUSAL), said);
    assert.equal(repeated(said, text.replace('\n', '')), null);
  }
});
