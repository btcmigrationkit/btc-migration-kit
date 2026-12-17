// Audit 3, scope "classification": the WebAssembly module against the command line, and the module
// people are served against the one this repository holds.
//
//   node --test scripts/audit3-parity.test.mjs                  (after cargo build -p bmk-cli)
//   AUDIT3_ONLINE=1 node --test scripts/audit3-parity.test.mjs  (reads npm and the site, read-only)
//
//   PASSING   for the two files of crates/bmk-cli/tests/audit3_parity/ (an address of every kind,
//             facts that put them at every level a partial history gives), the module of wasm/pkg
//             returns the bytes `bmk scan` writes; crates/bmk-cli/tests/audit3_parity.rs holds the
//             local API to the same bytes;
//   BREAKING  a list of another network and facts of another network are refused by both in the same
//             words;
//   NEUTRAL   wasm/pkg holds the files its manifest hashes, and the module says it is version 0.2.0;
//   INVERSE   (online) the files of @btcmigrationkit/wasm 0.2.0 on npm are the files of wasm/pkg;
//   DERIVED   (online) the page of btcmigrationkit.com loads that same module and glue.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { KIT_DIR, PKG_DIR, cargoTargetDir } from '../wasm/build.mjs';
import { kit_info, scan_address_list } from '../wasm/node.js';

const DATA = join(KIT_DIR, 'crates', 'bmk-cli', 'tests', 'audit3_parity');
const FACTS = join(DATA, 'facts.json');
const ADDRESSES = join(DATA, 'addresses.txt');
const BMK = join(cargoTargetDir(), 'debug', 'bmk');
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const manifest = JSON.parse(readFileSync(join(PKG_DIR, 'manifest.json'), 'utf8'));
const online = process.env.AUDIT3_ONLINE === '1';
const bmk = (...args) => spawnSync(BMK, args, { encoding: 'buffer', maxBuffer: 1 << 26 });

test('PASSING: the module returns for the two committed files the bytes the command line writes', () => {
  const cli = bmk('scan', '--network', 'bitcoin', '--facts', FACTS, '--addresses', ADDRESSES);
  assert.equal(cli.status, 0, cli.stderr.toString());
  const module = scan_address_list(readFileSync(FACTS, 'utf8'), readFileSync(ADDRESSES, 'utf8'), 'bitcoin');
  assert.ok(Buffer.from(module, 'utf8').equals(cli.stdout), 'the two reports differ');
  const report = JSON.parse(module);
  assert.equal(report.outputs.length, 8);
  assert.deepEqual([...new Set(report.outputs.map((o) => o.level))].sort(), ['EXPOSED_AT_REST', 'UNDETERMINED']);
});

test('BREAKING: a list and facts of another network are refused by the module and the command line in the same words', () => {
  const facts = readFileSync(FACTS, 'utf8');
  const list = readFileSync(ADDRESSES, 'utf8');
  for (const network of ['testnet4', 'regtest']) {
    const cli = bmk('scan', '--network', network, '--facts', FACTS, '--addresses', ADDRESSES);
    assert.notEqual(cli.status, 0);
    let said = null;
    try {
      scan_address_list(facts, list, network);
    } catch (e) {
      said = String(e.message);
    }
    assert.ok(said, 'the module refused');
    // The command line writes "error: " before the words the module throws.
    assert.equal(cli.stderr.toString().trim(), `error: ${said}`, network);
  }
});

test('NEUTRAL: wasm/pkg holds the files its manifest hashes, and the module is version 0.2.0', () => {
  for (const a of manifest.artifacts) assert.equal(sha256(readFileSync(join(PKG_DIR, a.file))), a.sha256, a.file);
  assert.equal(JSON.parse(kit_info()).module_version, '0.2.0');
  assert.equal(JSON.parse(readFileSync(join(KIT_DIR, 'wasm', 'package.json'), 'utf8')).version, '0.2.0');
});

/** The files of a .tgz, by name. */
function untar(tgz) {
  const tar = gunzipSync(tgz);
  const files = new Map();
  for (let at = 0; at + 512 <= tar.length;) {
    const name = tar.subarray(at, at + 100).toString('utf8').replace(/\0.*$/, '');
    if (!name) break;
    const size = parseInt(tar.subarray(at + 124, at + 136).toString('utf8').replace(/\0.*$/, '').trim(), 8);
    files.set(name, tar.subarray(at + 512, at + 512 + size));
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

const get = async (url) => {
  const res = await fetch(url, { headers: { 'user-agent': 'curl' }, redirect: 'follow' });
  assert.equal(res.status, 200, url);
  return Buffer.from(await res.arrayBuffer());
};

test('INVERSE: the files of @btcmigrationkit/wasm 0.2.0 on npm are the files of wasm/pkg', { skip: !online && 'AUDIT3_ONLINE=1 reads the registry' }, async () => {
  const meta = JSON.parse((await get('https://registry.npmjs.org/@btcmigrationkit/wasm/0.2.0')).toString('utf8'));
  assert.equal(meta.version, '0.2.0');
  const tgz = await get(meta.dist.tarball);
  assert.equal(createHash('sha1').update(tgz).digest('hex'), meta.dist.shasum);
  const files = untar(tgz);
  for (const a of manifest.artifacts) {
    assert.equal(sha256(files.get(`package/pkg/${a.file}`)), a.sha256, a.file);
  }
  assert.ok(files.get('package/pkg/manifest.json').equals(readFileSync(join(PKG_DIR, 'manifest.json'))), 'manifest.json');
  for (const name of ['node.js', 'index.d.ts', 'package.json']) {
    assert.ok(files.get(`package/${name}`).equals(readFileSync(join(KIT_DIR, 'wasm', name))), name);
  }
});

test('DERIVED: the page online loads the module and the glue of wasm/pkg', { skip: !online && 'AUDIT3_ONLINE=1 reads the site' }, async () => {
  const hashOf = (file) => manifest.artifacts.find((a) => a.file === file).sha256;
  assert.equal(sha256(await get('https://btcmigrationkit.com/pkg/bmk_wasm_bg.wasm')), hashOf('bmk_wasm_bg.wasm'));
  await new Promise((r) => setTimeout(r, 1000));
  assert.equal(sha256(await get('https://btcmigrationkit.com/pkg/bmk_wasm.js')), hashOf('bmk_wasm.js'));
  await new Promise((r) => setTimeout(r, 1000));
  // The page's script is the one of this repository's web/app.js, which imports ./pkg/bmk_wasm.js.
  const app = (await get('https://btcmigrationkit.com/app.js')).toString('utf8');
  assert.match(app, /from '\.\/pkg\/bmk_wasm\.js'/);
});
