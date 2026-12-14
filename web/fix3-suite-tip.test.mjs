// Correction of audit 3, lot "suite-a", n° 4: the address-check page's reader (web/esplora-facts.js)
// failed when a block arrived during the reading, and checked no header's work. It now checks its
// tip as the kit's sources do (crates/bmk-sources/src/script_scan.rs, check_tip, and work.rs: the
// same checkpoint and floor) and leaves aside what arrives above the first tip, unless that touches
// an address read, whose statistics are not read at a height.
//
//   node --test web/fix3-suite-tip.test.mjs        (no module needed: the reader alone)
//
//   PASSING   on the real tips mempool.space and blockstream.info gave (block 980,050 and 980,048),
//             the tip is checked and the facts name it
//   BREAKING  a made-up tip, a header that asks less work than the floor or does not meet its own
//             target, another block at the tip's height, a tip below the checkpoint, a coinbase that
//             states another height, another transaction, a Merkle proof that does not hold: refused
//   NEUTRAL   on a test network only the block at the tip's height is asked; a block on top that
//             touches no address read leaves the facts as a quiet reading gives them
//   INVERSE   a block on top that touches an address read, and a chain that changed at or below the
//             first tip, fail the reading; the same reading without them passes
//   DERIVED   the page's numbers are work.rs's, its floor is the checkpoint's target four times
//             easier per retarget (two at most after it), every header the kit's recordings hold
//             passes, and a reading asks five requests more on the main network, one on a test
//             network, one more when the tip moved

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { CHECKPOINT_BITS, CHECKPOINT_HEIGHT, FLOOR_PERIODS, FactsUnreadable, MAX_TARGET, RETARGET_PERIOD, checkHeader, easiestTarget, esploraFacts, targetOf } from './esplora-facts.js';
import { mainnetTip, recording } from './fix3-suite-mainnet-tip.mjs';

const KIT = join(dirname(fileURLToPath(import.meta.url)), '..');
const BASE = 'https://esplora.test/api';
const ADDRESS = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu';
const SPK = `0014${'11'.repeat(20)}`;
const ENTRIES = [{ address: ADDRESS, script_pubkey: SPK }];
const READ_AT = '2026-12-14T00:00:00Z';

const sha256d = (b) => createHash('sha256').update(createHash('sha256').update(b).digest()).digest();
const hashOf = (headerHex) => Buffer.from(sha256d(Buffer.from(headerHex, 'hex'))).reverse().toString('hex');
const edited = (headerHex, at, value) => {
  const b = Buffer.from(headerHex, 'hex');
  b.writeUInt32LE(value >>> 0, at);
  return b.toString('hex');
};

/** An address the server knows with `txCount` transactions and `page` as its history. */
function addressRoutes(txCount = 0, page = []) {
  return {
    [`address/${ADDRESS}`]: JSON.stringify({ chain_stats: { tx_count: txCount, funded_txo_count: txCount, spent_txo_count: 0 } }),
    [`address/${ADDRESS}/utxo`]: '[]',
    [`address/${ADDRESS}/txs/chain`]: JSON.stringify(page),
  };
}

/** A fake Esplora answering `routes` (a function is called at each request); 404 otherwise. */
function serve(routes) {
  const asked = [];
  const fetchFn = async (url) => {
    const path = url.slice(BASE.length + 1);
    asked.push(path);
    const body = typeof routes[path] === 'function' ? routes[path]() : routes[path];
    if (body === undefined) return { ok: false, status: 404, text: async () => '' };
    return { ok: true, status: 200, text: async () => body };
  };
  return { fetchFn, asked };
}

const read = (routes, network = 'bitcoin') => {
  const s = serve(routes);
  return esploraFacts({ fetchFn: s.fetchFn, base: BASE, network, entries: ENTRIES, readAt: READ_AT }).then((facts) => ({ facts, asked: s.asked }));
};

/** The real tip of the main network (mempool.space's recording), and the routes of the address. */
const real = (server = 'mempool.space', txCount = 0, page = []) => {
  const m = mainnetTip(server);
  return { ...m, routes: { ...m.routes, ...addressRoutes(txCount, page) } };
};

/** The routes of a tip whose header is `header` at `height`, the real tip's coinbase answers kept. */
function forged(header, height) {
  const m = mainnetTip();
  const hash = hashOf(header);
  return {
    hash,
    routes: {
      ...m.routes,
      ...addressRoutes(),
      'blocks/tip/hash': hash,
      [`block/${hash}`]: JSON.stringify({ id: hash, height }),
      [`block-height/${height}`]: hash,
      [`block/${hash}/header`]: header,
      [`block/${hash}/txid/0`]: m.coinbase,
    },
  };
}

const refusedWith = (says) => (e) => e instanceof FactsUnreadable && e.message.includes(says);

test('PASSING: on the real tips two servers gave, the tip is checked and the facts name it', async () => {
  for (const server of ['mempool.space', 'blockstream.info']) {
    const { tip, coinbase, routes } = real(server);
    const { facts, asked } = await read(routes);
    assert.deepEqual(facts.tip, tip, server);
    for (const path of [`block-height/${tip.height}`, `block/${tip.hash}/header`, `block/${tip.hash}/txid/0`, `tx/${coinbase}/hex`, `tx/${coinbase}/merkle-proof`]) {
      assert.ok(asked.includes(path), `${server}: ${path}`);
    }
    assert.ok(tip.height >= CHECKPOINT_HEIGHT);
  }
});

test('BREAKING: a tip the server made up, or whose work, height, first transaction or proof does not hold, is refused', async () => {
  const m = mainnetTip();
  const header = m.routes[`block/${m.tip.hash}/header`];
  const fake = '00000000000000000001aa00000000000000000000000000000000000000beef';
  const cases = [
    // A made-up tip: no block of the chain at its height, no header.
    [{ ...addressRoutes(), 'blocks/tip/hash': fake, [`block/${fake}`]: JSON.stringify({ id: fake, height: 990000 }) }, 'HTTP 404'],
    // The easiest target the network has: less work than the floor asks.
    [forged(edited(header, 72, 0x1d00ffff), m.tip.height).routes, 'asks less work than the main network can at that height'],
    // Another nonce: the hash no longer meets the header's own target.
    [forged(edited(header, 76, 1), m.tip.height).routes, 'does not carry the work its own target asks'],
    // Another block at the tip's height.
    [{ ...m.routes, ...addressRoutes(), [`block-height/${m.tip.height}`]: fake }, 'its chain holds another block there'],
    // The real header, named one block higher: its coinbase states its own height (BIP 34).
    [
      { ...m.routes, ...addressRoutes(), [`block/${m.tip.hash}`]: JSON.stringify({ id: m.tip.hash, height: m.tip.height + 1 }), [`block-height/${m.tip.height + 1}`]: m.tip.hash },
      'does not state it (BIP 34)',
    ],
    // The real header, named below the checkpoint: the floor there lets it pass, the checkpoint not.
    [
      { ...m.routes, ...addressRoutes(), [`block/${m.tip.hash}`]: JSON.stringify({ id: m.tip.hash, height: 979000 }), 'block-height/979000': m.tip.hash },
      `is below block ${CHECKPOINT_HEIGHT}`,
    ],
    // Another transaction under the coinbase's txid.
    [{ ...m.routes, ...addressRoutes(), [`tx/${m.coinbase}/hex`]: `02000000000100${'00'.repeat(4)}` }, 'first transaction'],
    // A proof in another position, or for another height.
    [{ ...m.routes, ...addressRoutes(), [`tx/${m.coinbase}/merkle-proof`]: JSON.stringify({ ...JSON.parse(m.routes[`tx/${m.coinbase}/merkle-proof`]), pos: 1 }) }, 'Merkle proof does not put'],
    [{ ...m.routes, ...addressRoutes(), [`tx/${m.coinbase}/merkle-proof`]: JSON.stringify({ ...JSON.parse(m.routes[`tx/${m.coinbase}/merkle-proof`]), block_height: m.tip.height - 1 }) }, 'Merkle proof does not put'],
    // The block the server describes is not the tip it named.
    [{ ...m.routes, ...addressRoutes(), [`block/${m.tip.hash}`]: JSON.stringify({ id: fake, height: m.tip.height }) }, 'is not the tip it named'],
  ];
  for (const [routes, says] of cases) {
    await assert.rejects(read(routes), refusedWith(says), says);
  }
});

test('NEUTRAL: a test network asks only the block at the tip\'s height, and a block on top that touches nothing changes nothing', async () => {
  const tip = { height: 300, hash: `${'00'.repeat(31)}2c` };
  const regtest = { ...addressRoutes(), 'blocks/tip/hash': tip.hash, [`block/${tip.hash}`]: JSON.stringify({ id: tip.hash, height: tip.height }), [`block-height/${tip.height}`]: tip.hash };
  for (const network of ['regtest', 'signet', 'testnet4']) {
    const { facts, asked } = await read(regtest, network);
    assert.deepEqual(facts.tip, tip, network);
    assert.ok(!asked.some((p) => p.endsWith('/header') || p.includes('/txid/') || p.endsWith('/merkle-proof')), network);
  }
  const quiet = await read(real().routes);
  let tips = 0;
  const moved = await read({ ...real().routes, 'blocks/tip/hash': () => (tips++ === 0 ? quiet.facts.tip.hash : 'ff'.repeat(32)) });
  assert.deepEqual(moved.facts, quiet.facts);
});

test('INVERSE: a block on top that touches an address read, or a chain changed at or below the first tip, fails the reading', async () => {
  const { tip } = mainnetTip();
  const above = [{ txid: 'ab'.repeat(32), status: { confirmed: true, block_height: tip.height + 1 }, vin: [] }];
  const below = [{ txid: 'ab'.repeat(32), status: { confirmed: true, block_height: tip.height - 100 }, vin: [] }];
  let tips = 0;
  const moving = () => (tips++ === 0 ? tip.hash : 'ff'.repeat(32));
  await assert.rejects(read({ ...real('mempool.space', 1, above).routes, 'blocks/tip/hash': moving }), refusedWith('touches an address read'));
  tips = 0;
  const kept = await read({ ...real('mempool.space', 1, below).routes, 'blocks/tip/hash': moving });
  assert.deepEqual(kept.facts.tip, tip);
  // A waiting transaction is no block on top.
  const waiting = [{ txid: 'cd'.repeat(32), status: { confirmed: false }, vin: [] }, ...below];
  await read(real('mempool.space', 1, waiting).routes);
  tips = 0;
  let heights = 0;
  const reorganised = { ...real().routes, 'blocks/tip/hash': moving, [`block-height/${tip.height}`]: () => (heights++ === 0 ? tip.hash : 'ee'.repeat(32)) };
  await assert.rejects(read(reorganised), refusedWith(`the chain changed at or below block ${tip.height}`));
});

test('DERIVED: the numbers are work.rs\'s, the floor follows the retargets, the recorded headers pass, and the requests are counted', async () => {
  const work = readFileSync(join(KIT, 'crates', 'bmk-sources', 'src', 'work.rs'), 'utf8');
  const constant = (name) => {
    const m = work.match(new RegExp(`pub const ${name}: u32 = (0x[0-9a-fA-F_]+|[0-9_]+);`));
    assert.ok(m, name);
    return Number(m[1].replaceAll('_', ''));
  };
  assert.equal(CHECKPOINT_HEIGHT, constant('CHECKPOINT_HEIGHT'));
  assert.equal(CHECKPOINT_BITS, constant('CHECKPOINT_BITS'));
  assert.equal(RETARGET_PERIOD, constant('RETARGET_PERIOD'));
  assert.equal(FLOOR_PERIODS, constant('FLOOR_PERIODS'));
  assert.equal(MAX_TARGET, targetOf(0x1d00ffff), 'the network\'s easiest target, as bits 0x1d00ffff give it');

  const pinned = targetOf(CHECKPOINT_BITS);
  const at = (periods) => easiestTarget(CHECKPOINT_HEIGHT + periods * RETARGET_PERIOD);
  assert.equal(at(0), pinned);
  assert.equal(easiestTarget(CHECKPOINT_HEIGHT + RETARGET_PERIOD - 1), pinned);
  assert.equal(at(1), pinned * 4n);
  assert.equal(at(2), pinned * 16n);
  assert.equal(at(50), pinned * 16n, 'two retargets at most after the checkpoint');
  assert.equal(at(-1), pinned * 16n, 'one retarget back, and one more for the rounding');
  assert.equal(easiestTarget(0), MAX_TARGET, 'far back, the network\'s easiest');

  for (const server of ['mempool.space', 'blockstream.info']) {
    const { answers } = recording(server);
    const heights = new Map(Object.entries(answers).filter(([p]) => p.startsWith('/block-height/')).map(([p, a]) => [a.text, Number(p.split('/')[2])]));
    let checked = 0;
    for (const [path, a] of Object.entries(answers)) {
      const hash = path.match(/^\/block\/([0-9a-f]{64})\/header$/)?.[1];
      if (!hash || !heights.has(hash)) continue;
      assert.equal(hashOf(a.text), hash, path);
      checkHeader(heights.get(hash), Buffer.from(a.text, 'hex'), hash);
      checked += 1;
    }
    assert.ok(checked >= 10, `${server}: ${checked} headers`);
  }

  const { tip, coinbase, routes } = real();
  const quiet = await read(routes);
  assert.deepEqual(quiet.asked, ['blocks/tip/hash', `block/${tip.hash}`, `block-height/${tip.height}`, `block/${tip.hash}/header`, `block/${tip.hash}/txid/0`, `tx/${coinbase}/hex`, `tx/${coinbase}/merkle-proof`, `address/${ADDRESS}`, `address/${ADDRESS}/utxo`, 'blocks/tip/hash']);
  let tips = 0;
  const moved = await read({ ...routes, 'blocks/tip/hash': () => (tips++ === 0 ? tip.hash : 'ff'.repeat(32)) });
  assert.deepEqual(moved.asked, [...quiet.asked, `block-height/${tip.height}`]);
});
