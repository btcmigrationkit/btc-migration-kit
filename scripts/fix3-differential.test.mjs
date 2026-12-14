// Correction of audit 3, lot "secrets", n° 13: the kit reads the key an unspent output of the facts
// shows (P2PK, bare multisig, P2TR) as published, and the differential bench (bench/differential/
// diff.py) gives the reference implementation the same evidence, so that the two still agree.
//
//   KIT_REFERENCE_DIR=... node --test scripts/fix3-differential.test.mjs   (after cargo build -p bmk-cli)
//
//   PASSING   the outputs of combo(KEY) beside an unspent P2PK output of KEY, no transaction listed:
//             the hash outputs are EXPOSED_AT_REST, and the reference gives each the kit's level;
//   BREAKING  a report whose level differs from the reference's is told apart, by its output;
//   NEUTRAL   the repository's example facts and report: no difference, as before;
//   INVERSE   the transaction that created the P2PK output listed instead: the same levels;
//   DERIVED   every report of the migration vectors: no difference.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { KIT_DIR, cargoTargetDir } from '../wasm/build.mjs';
import { parse_addresses } from '../wasm/node.js';

const REFERENCE = process.env.KIT_REFERENCE_DIR;
const skip = !REFERENCE && 'KIT_REFERENCE_DIR names a checkout of the reference implementation';
const BMK = join(cargoTargetDir(), 'debug', 'bmk');
const DIFF = join(KIT_DIR, 'bench', 'differential', 'diff.py');
/** BIP 84's first receive key of the "abandon ... about" test phrase, and its address (public test data). */
const KEY = '0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c';
const P2WPKH = JSON.parse(parse_addresses('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', 'bitcoin'))[0].script_pubkey;
const P2PK = `21${KEY}ac`;
const TIP = { height: 900000, hash: `${'00'.repeat(31)}2c` };
const work = mkdtempSync(join(tmpdir(), 'bmk-fix3-differential-'));

const diff = (...args) => spawnSync('python3', ['-I', DIFF, '--reference', REFERENCE, ...args], { encoding: 'utf8', env: { ...process.env, PYTHONDONTWRITEBYTECODE: '1' } });

/** A raw transaction of one input (from an unrelated script) and one output of `value` to `spk`, and its id. */
function creating(spk, value) {
  const u32 = (x) => { const b = Buffer.alloc(4); b.writeUInt32LE(x); return b; };
  const u64 = (x) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(x)); return b; };
  const script = Buffer.from(spk, 'hex');
  const raw = Buffer.concat([u32(2), Buffer.from([1]), Buffer.alloc(32, 7), u32(0), Buffer.from([0]), u32(0xffffffff), Buffer.from([1]), u64(value), Buffer.from([script.length]), script, u32(0)]);
  const hash = (b) => createHash('sha256').update(b).digest();
  return { hex: raw.toString('hex'), txid: Buffer.from(hash(hash(raw))).reverse().toString('hex') };
}

/** Facts with an unspent P2PK output of KEY and one P2WPKH output of KEY; `listed` lists the P2PK one's transaction. */
function facts(listed) {
  const t = creating(P2PK, 5000);
  return {
    format: 'chain-facts/1', network: 'bitcoin', tip: TIP, history: 'complete', bip360_active: false,
    utxos: [
      { outpoint: `${t.txid}:0`, script_pubkey: P2PK, value_sats: 5000, height: 700000 },
      { outpoint: `${'ab'.repeat(32)}:1`, script_pubkey: P2WPKH, value_sats: 90000, height: 800000 },
    ],
    ...(listed ? { transactions: [{ txid: t.txid, height: 700000, hex: t.hex, prevout_scripts: [`0014${'cd'.repeat(20)}`] }] } : {}),
  };
}

/** Writes `doc`, scans combo(KEY) against it, and returns the two paths and the report. */
function scanned(name, doc) {
  const factsPath = join(work, `${name}-facts.json`);
  const reportPath = join(work, `${name}-report.json`);
  writeFileSync(factsPath, JSON.stringify(doc));
  const o = spawnSync(BMK, ['scan', '--network', 'bitcoin', '--facts', factsPath, '--descriptor', `combo(${KEY})`, '--out', reportPath], { encoding: 'utf8' });
  assert.equal(o.status, 0, o.stderr);
  return { factsPath, reportPath, report: JSON.parse(readFileSync(reportPath, 'utf8')) };
}

const levels = (report) => Object.fromEntries(report.outputs.map((o) => [o.script_pubkey, o.level]));

test('PASSING: beside an unspent P2PK output of the key, its hash outputs are visible, and the reference agrees', { skip }, () => {
  const { factsPath, reportPath, report } = scanned('alone', facts(false));
  assert.deepEqual(levels(report), { [P2PK]: 'EXPOSED_AT_REST', [P2WPKH]: 'EXPOSED_AT_REST' });
  const d = diff('facts', factsPath, reportPath);
  assert.equal(d.status, 0, d.stdout + d.stderr);
  assert.match(d.stdout, /2 outputs compared, 0 differences/);
});

test('BREAKING: a report whose level is not the reference\'s is told apart, by its output', { skip }, () => {
  const { factsPath, report } = scanned('tampered', facts(false));
  for (const o of report.outputs) if (o.script_pubkey === P2WPKH) o.level = 'EXPOSED_ON_SPEND';
  const tampered = join(work, 'tampered-report-changed.json');
  writeFileSync(tampered, JSON.stringify(report));
  const d = diff('facts', factsPath, tampered);
  assert.equal(d.status, 1, d.stdout + d.stderr);
  assert.match(d.stdout, /DIFFERENCE .*(ab){32}:1 \(\w+\): kit EXPOSED_ON_SPEND, reference EXPOSED_AT_REST/);
  assert.match(d.stdout, /2 outputs compared, 1 differences/);
});

test('NEUTRAL: the example facts and their report show no difference, as before', { skip }, () => {
  const reportPath = join(work, 'example-report.json');
  const o = spawnSync(BMK, ['scan', '--network', 'regtest', '--facts', join(KIT_DIR, 'examples', 'regtest-facts.json'), '--addresses', join(KIT_DIR, 'examples', 'regtest-addresses.txt'), '--out', reportPath], { encoding: 'utf8' });
  assert.equal(o.status, 0, o.stderr);
  const d = diff('facts', join(KIT_DIR, 'examples', 'regtest-facts.json'), reportPath);
  assert.equal(d.status, 0, d.stdout + d.stderr);
  assert.match(d.stdout, / 0 differences/);
});

test('INVERSE: the transaction that created the P2PK output listed instead gives the same levels', { skip }, () => {
  const alone = scanned('again', facts(false)).report;
  const { factsPath, reportPath, report } = scanned('listed', facts(true));
  assert.deepEqual(levels(report), levels(alone));
  const d = diff('facts', factsPath, reportPath);
  assert.equal(d.status, 0, d.stdout + d.stderr);
});

test('DERIVED: every report of the migration vectors agrees with the reference', { skip }, () => {
  const d = diff('migration', join(KIT_DIR, 'vectors', 'migration', 'migration-vectors-1.json'));
  assert.equal(d.status, 0, d.stdout + d.stderr);
  assert.match(d.stdout, / 0 differences/);
});
