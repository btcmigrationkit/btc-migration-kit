// The parts of refetch.mjs that need no network: reading a transaction, the unspent outputs that follow
// from the listed transactions, and the rules that establish a level. Run by `scripts/ci.sh vectors`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { HEIGHT, SERVERS, comparable, establish, parseTx, recognize, restrict, secX, sums, unspentAt, xonlyX } from './refetch.mjs';

const DIR = dirname(fileURLToPath(import.meta.url));
const load = (name) => JSON.parse(readFileSync(join(DIR, name), 'utf8'));
const facts = load('facts-975019-mempool.space.json');
const known = load('known-answers.json');
const index = load('index-975019.json');
const scriptsOf = () => new Set(known.scripts.map((s) => s.script_pubkey));

/** A transaction of one input spending `outpoint` and one output, serialized without witness. */
function spending(outpoint, script) {
  const [txid, vout] = outpoint.split(':');
  const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
  const value = Buffer.alloc(8);
  value.writeBigUInt64LE(1000n);
  const raw = Buffer.concat([u32(2), Buffer.from([1]), Buffer.from(txid, 'hex').reverse(), u32(Number(vout)), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), value, Buffer.from([script.length / 2]), Buffer.from(script, 'hex'), u32(0)]);
  return raw.toString('hex');
}

test('PASSING: every transaction of the facts reads back to its own id', () => {
  for (const t of facts.transactions) assert.equal(parseTx(t.hex).txid, t.txid);
});

test('PASSING: the rules written here give every script its known level from the facts', () => {
  for (const s of known.scripts) {
    const lookup = index.lookups.find((l) => l.script_pubkey === s.script_pubkey);
    const answer = establish(facts, s.script_pubkey, lookup, lookup?.found ? 0 : null);
    assert.equal(answer.level, s.level, s.id);
    assert.equal(answer.type, s.type, s.id);
  }
});

test('NEUTRAL: the outputs the kit lists unspent at the block follow from the transactions it lists, for either server', () => {
  for (const server of SERVERS) {
    const f = load(`facts-975019-${server}.json`);
    assert.deepEqual(unspentAt(f, scriptsOf()), [...f.utxos].sort((a, b) => (a.outpoint < b.outpoint ? -1 : 1)), server);
    assert.deepEqual(restrict(f, scriptsOf()), f, server);
  }
});

test('INVERSE: a spend added takes the output away; the facts of some scripts and of the others make the whole', () => {
  const target = facts.utxos[0];
  const raw = spending(target.outpoint, '6a');
  const spend = { txid: parseTx(raw).txid, height: HEIGHT, hex: raw, prevout_scripts: [target.script_pubkey] };
  const after = unspentAt({ ...facts, transactions: [...facts.transactions, spend] }, scriptsOf());
  assert.equal(after.length, facts.utxos.length - 1);
  assert.ok(!after.some((u) => u.outpoint === target.outpoint));
  const ids = known.scripts.map((s) => s.script_pubkey);
  const [some, others] = [new Set(ids.slice(0, 10)), new Set(ids.slice(10))];
  const parts = [restrict(facts, some), restrict(facts, others)];
  assert.equal(parts[0].utxos.length + parts[1].utxos.length, facts.utxos.length);
  assert.ok(parts.every((p) => p.transactions.length < facts.transactions.length));
});

test('BREAKING: bytes that are not the transaction named, or a transaction above the tip, are refused', () => {
  const t = facts.transactions[0];
  assert.throws(() => parseTx(t.hex + '00'), /trailing bytes/);
  assert.throws(() => parseTx(t.hex.slice(0, -10)), /cut short/);
  assert.throws(() => unspentAt({ ...facts, transactions: [{ ...t, txid: '00'.repeat(32) }] }, scriptsOf()), /not the id of its bytes/);
  assert.throws(() => unspentAt({ ...facts, transactions: [{ ...t, height: HEIGHT + 1 }] }, scriptsOf()), /above the tip/);
});

test('DERIVED: key validity follows BIP 362, a hybrid key with the parity of y included', () => {
  const hybrid = recognize(known.scripts.find((s) => s.id === 'p2pk-hybrid-valid').script_pubkey).keys[0];
  assert.notEqual(secX(hybrid), null);
  const flipped = Buffer.from(hybrid);
  flipped[0] = 0x06;
  assert.equal(secX(flipped), null);
  const g = '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
  assert.notEqual(xonlyX(Buffer.from(g, 'hex')), null);
  assert.equal(xonlyX(Buffer.alloc(32)), null);
});

test('DERIVED: a later reading is compared on the facts and levels, not on the day nor the later spends; SHA256SUMS holds', () => {
  const text = JSON.stringify(known);
  const later = JSON.stringify({ ...known, read_on: '2099-01-01', entries: known.entries.map((e) => ({ ...e, later_spend_height: 999999 })) });
  assert.equal(comparable('known-answers.json', later), comparable('known-answers.json', text));
  const changed = JSON.stringify({ ...known, entries: known.entries.map((e, i) => (i ? e : { ...e, level: 'EXPOSED_ON_SPEND' })) });
  assert.notEqual(comparable('known-answers.json', changed), comparable('known-answers.json', text));
  assert.equal(sums(), readFileSync(join(DIR, 'SHA256SUMS'), 'utf8'));
});
