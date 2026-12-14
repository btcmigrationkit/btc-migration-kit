// For 0.1.4, lot "ngrave": the kit and the NGRAVE ZERO's protocols, held to NGRAVE's own libraries
// (github.com/ngraveio/ur-registry and github.com/ngraveio/bc-ur, MIT), taken as the reference
// implementation. They are installed in scripts/ngrave-reference only for this test, nothing global:
//
//   npm install --prefix scripts/ngrave-reference
//   node --test scripts/fix4-ngrave.test.mjs        (after cargo build -p bmk-cli)
//
// Without them the tests are skipped, and say so. On the migration vector wpkh-at-rest:
//
//   PASSING   NGRAVE's decoder reads the sign-request `bmk psbt --signer ngrave-zero` writes: its
//             sign-data is the kit's PSBT, its coin Bitcoin on a test network, its origin the kit;
//             and the account codes NGRAVE's encoder writes (a portfolio of a Bitcoin coin and an
//             Ethereum one) are read by `bmk scan`;
//   BREAKING  NGRAVE's own example of a detailed account, a Solana key, is refused by `bmk scan`;
//   NEUTRAL   NGRAVE's decoder reads the request whatever order its parts come in;
//   INVERSE   a sign-response NGRAVE's encoder writes, the signer's answer in it, is finalized by
//             `bmk finalize` into the vector's transaction;
//   DERIVED   the request-id NGRAVE reads is the kit's: a UUID of version 8 of the PSBT's SHA-256.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { KIT_DIR, cargoTargetDir } from '../wasm/build.mjs';

const REFERENCE = join(KIT_DIR, 'scripts', 'ngrave-reference');
const installed = existsSync(join(REFERENCE, 'node_modules', '@ngraveio', 'ur-sign'));
const skip = !installed && 'NGRAVE\'s libraries are not installed: npm install --prefix scripts/ngrave-reference';
const lib = installed ? createRequire(join(REFERENCE, 'package.json')) : null;
const BMK = join(cargoTargetDir(), 'debug', 'bmk');
const VECTOR = JSON.parse(readFileSync(join(KIT_DIR, 'vectors', 'migration', 'migration-vectors-1.json'), 'utf8')).cases.find((c) => c.id === 'wpkh-at-rest');
/** BIP 84's account key of the "abandon ... about" test phrase (public test data), master fingerprint 73c5da0a. */
const BIP84_XPUB = 'xpub6CatWdiZiodmUeTDp8LT5or8nmbKNcuyvz7WyksVFkKB4RHwCD3XyuvPEbvqAQY3rAPshWcMLoP2fMFMKHPJ4ZeZXYVUhLv1VMrjPC7PW6V';
const MASTER = 0x73c5da0a;
/** NGRAVE's example of a detailed account (ur-registry, multi-layer-sync README): a Solana key. */
const SOLANA_EXAMPLE = 'ur:detailed-account/oyadtantjlotadwkaxhdclaowdverokopdinhseeroisyalksaykctjshedprnuyjyfgrovawewftyghceglrpkgamtantjooyadlocsdwykcfadykykaeykaeykionnimfd';

const work = mkdtempSync(join(tmpdir(), 'bmk-fix4-ngrave-'));
const bmk = (...args) => spawnSync(BMK, args, { encoding: 'utf8' });

/** The kit's PSBT for the NGRAVE ZERO, written by `bmk psbt`: its directory, its parts. */
function written() {
  const plan = join(work, 'plan.json');
  const prev = join(work, 'prev.txt');
  const dir = join(work, 'psbt');
  writeFileSync(plan, VECTOR.plan.text);
  writeFileSync(prev, `${VECTOR.prev_txs.join('\n')}\n`);
  mkdirSync(dir, { recursive: true });
  const o = bmk('psbt', '--plan', plan, '--prev-txs', prev, '--signer', 'ngrave-zero', '--out-dir', dir);
  assert.equal(o.status, 0, o.stderr);
  return { plan, dir, parts: readFileSync(join(dir, 'tx-0.ur.txt'), 'utf8').trim().split('\n') };
}

/** What NGRAVE's decoder makes of `parts`. */
function decoded(parts) {
  // NGRAVE's types join the registry its decoder reads by, once their package is loaded.
  lib('@ngraveio/ur-sign');
  const { UrFountainDecoder } = lib('@ngraveio/bc-ur');
  const decoder = new UrFountainDecoder();
  for (const p of parts) decoder.receivePartUr(p.toLowerCase());
  assert.ok(decoder.isComplete() && decoder.isSuccessful(), 'NGRAVE\'s decoder completes the code');
  return decoder.getDecodedData();
}

/** The parts of `item` as NGRAVE's encoder writes them, the pure ones and as many mixed ones. */
function parts(item, max) {
  const { UrFountainEncoder } = lib('@ngraveio/bc-ur');
  return new UrFountainEncoder(item, max).getAllPartsUr(1).map((u) => u.toString());
}

/** The fields of an extended public key: its key, chain code and parent fingerprint (base58check). */
function xpubFields(xpub) {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
  let n = 0n;
  for (const c of xpub) n = n * 58n + BigInt(alphabet.indexOf(c));
  const bytes = Buffer.from(n.toString(16).padStart(164, '0'), 'hex');
  return { parentFingerprint: bytes.readUInt32BE(5), chainCode: bytes.subarray(13, 45), keyData: bytes.subarray(45, 78) };
}

/** `bmk scan` of the account code `code` against facts that hold nothing: its exit and its error. */
function scan(code) {
  const facts = join(work, 'empty-facts.json');
  writeFileSync(facts, JSON.stringify({ format: 'chain-facts/1', network: 'bitcoin', tip: { height: 0, hash: '0'.repeat(64) }, history: 'partial', bip360_active: false }));
  const file = join(work, `code-${createHash('sha256').update(code).digest('hex').slice(0, 8)}.txt`);
  writeFileSync(file, `${code}\n`);
  return bmk('scan', '--network', 'bitcoin', '--facts', facts, '--descriptor-file', file, '--out', join(work, 'report.json'));
}

test('PASSING: NGRAVE\'s decoder reads the kit\'s sign-request, and bmk scan reads the portfolio NGRAVE\'s encoder writes', { skip }, () => {
  const { SignRequest } = lib('@ngraveio/ur-sign');
  const { dir, parts: request } = written();
  const read = decoded(request);
  assert.ok(read instanceof SignRequest);
  assert.deepEqual(Buffer.from(read.getSignData()), readFileSync(join(dir, 'tx-0.psbt')));
  assert.equal(read.getCoinId().getType(), 1, 'regtest: SLIP-44 type 1');
  assert.equal(read.getOrigin(), 'BTC Migration Kit');
  assert.equal(read.getDerivationPath(), undefined);

  const { HDKey, Keypath, OutputDescriptor } = lib('@ngraveio/ur-blockchain-commons');
  const { CoinIdentity } = lib('@ngraveio/ur-coin-identity');
  const { DetailedAccount, PortfolioCoin, Portfolio } = lib('@ngraveio/ur-sync');
  const { keyData, chainCode, parentFingerprint } = xpubFields(BIP84_XPUB);
  const key = (path) => new HDKey({ isMaster: false, keyData: Buffer.from(keyData), chainCode: Buffer.from(chainCode), origin: new Keypath({ path }), parentFingerprint });
  const bitcoin = new PortfolioCoin({ coinId: new CoinIdentity(8, 0), accounts: [new DetailedAccount({ account: new OutputDescriptor({ source: 'wpkh(@0)', keys: [key("m/84'/0'/0'")] }) })], masterFingerprint: MASTER });
  const ethereum = new PortfolioCoin({ coinId: new CoinIdentity(8, 60), accounts: [new DetailedAccount({ account: key("m/44'/60'/0'") })] });
  const code = parts(new Portfolio({ coins: [ethereum, bitcoin] }), 120);
  const o = scan(code.join('\n'));
  assert.equal(o.status, 0, o.stderr);
});

test('BREAKING: NGRAVE\'s own example of a Solana account is refused by bmk scan', { skip }, () => {
  const o = scan(SOLANA_EXAMPLE);
  assert.equal(o.status, 3, o.stderr);
  assert.ok(!o.stderr.includes(SOLANA_EXAMPLE.slice(20, 40)), o.stderr);
});

test('NEUTRAL: NGRAVE\'s decoder reads the kit\'s request whatever order its parts come in', { skip }, () => {
  const { parts: request } = written();
  const forward = decoded(request);
  const backward = decoded([...request].reverse());
  assert.deepEqual(Buffer.from(backward.getSignData()), Buffer.from(forward.getSignData()));
});

test('INVERSE: a sign-response NGRAVE\'s encoder writes is finalized by bmk finalize into the vector\'s transaction', { skip }, () => {
  const { SignResponse } = lib('@ngraveio/ur-sign');
  const { plan, parts: request } = written();
  const read = decoded(request);
  const ours = join(work, 'ours.psbt.txt');
  writeFileSync(ours, `${VECTOR.psbts[0].base64}\n`);
  const response = new SignResponse({ requestId: read.getRequestId(), signature: Buffer.from(VECTOR.answers[0][0], 'base64'), origin: 'NGRAVE ZERO' });
  const answer = join(work, 'answer.ur.txt');
  writeFileSync(answer, `${parts(response, 100).join('\n')}\n`);
  const out = join(work, 'tx.hex');
  const o = bmk('finalize', '--plan', plan, '--psbt', ours, '--answer', answer, '--out', out);
  assert.equal(o.status, 0, o.stderr);
  assert.equal(readFileSync(out, 'utf8').trim(), VECTOR.finalized[0].hex);
});

test('DERIVED: the request-id NGRAVE reads is a UUID of version 8 of the PSBT\'s SHA-256', { skip }, () => {
  const { dir, parts: request } = written();
  const id = Buffer.from(createHash('sha256').update(readFileSync(join(dir, 'tx-0.psbt'))).digest().subarray(0, 16));
  id[6] = (id[6] & 0x0f) | 0x80;
  id[8] = (id[8] & 0x3f) | 0x80;
  assert.deepEqual(Buffer.from(decoded(request).getRequestId().data), id);
});
