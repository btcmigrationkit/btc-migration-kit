// Audit 3, perimeter "serveur": the address-check page's reader (web/esplora-facts.js) on the real
// answers of two public servers, replayed offline, then against a server that lies.
//
//   node --test web/audit3-serveur.test.mjs        (after `node wasm/build.mjs`, as web/page.test.mjs)
//
// The answers were recorded on 2026-12-14 from mempool.space and blockstream.info for the two
// addresses of the main network proof (examples/mainnet-proof-2026-12): the Taproot address the
// coins left and the SegWit address they went to. They are in web/audit3-serveur-data/, reduced to
// what the reader reads.
//
//   PASSING   on each server's real answers the reader gives the proof's unspent output and the
//             module names its level as the proof's report does;
//   BREAKING  a server that answers another transaction's bytes under a listed txid is refused by
//             the module (the txid is computed again), and one that answers the real 429 page of
//             mempool.space for an address leaves that address out, or fails the reading;
//   NEUTRAL   mempool.space and blockstream.info give the page the same facts;
//   INVERSE   from the page's facts back to the kit's: the transaction the page lists is in the facts
//             the app read for the proof, with the same bytes, height and spent scripts;
//   DERIVED   every request stays under the server's address, follows no redirect, sends no
//             credentials and no referrer, and a reading asks the server no more than it needs.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { FactsUnreadable, esploraFacts } from './esplora-facts.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = join(HERE, '..');
const glue = await import(join(KIT, 'wasm', 'pkg', 'bmk_wasm.js'));
glue.initSync({ module: readFileSync(join(KIT, 'wasm', 'pkg', 'bmk_wasm_bg.wasm')) });
const { parse_addresses, scan_address_list } = glue;

const json = (...parts) => JSON.parse(readFileSync(join(KIT, ...parts), 'utf8'));
const RECORDS = { 'mempool.space': json('web', 'audit3-serveur-data', 'web-mempool-space.json'), 'blockstream.info': json('web', 'audit3-serveur-data', 'web-blockstream-info.json') };
const PROOF = join('examples', 'mainnet-proof-2026-12');
const BEFORE = json(PROOF, 'report.json');
const AFTER = json(PROOF, 'after', 'report-after.json');
const KIT_FACTS = json(PROOF, 'after', 'facts-after.json');
const ADDRESSES = [BEFORE.outputs[0].address, AFTER.outputs[0].address];
const ENTRIES = JSON.parse(parse_addresses(ADDRESSES.join('\n'), 'bitcoin'));
// The 429 mempool.space answered this audit on 2026-12-14, its whole body.
const REAL_429 = '<html>\n<head><title>429 Too Many Requests</title></head>\n<body>\n<center><h1>429 Too Many Requests</h1></center>\n<center><h2>Sign Up for <a href="https://mempool.space/enterprise">Mempool Enterprise</a> to get increased API limits</h2></center>\n</body>\n</html>\n';

/** A fetch that answers what `record` holds, `overrides` first; 599 for a path never recorded. */
function replay(record, overrides = {}) {
  const asked = [];
  const fetchFn = async (url, init) => {
    asked.push({ url, init });
    const path = url.slice(record.upstream.length);
    const a = overrides[path] ?? record.answers[path] ?? { status: 599, text: `not recorded: ${path}` };
    return { ok: a.status >= 200 && a.status < 300, status: a.status, text: async () => a.text };
  };
  return { fetchFn, asked };
}

const read = (record, overrides, refused = null) => {
  const r = replay(record, overrides);
  return esploraFacts({ fetchFn: r.fetchFn, base: record.upstream, network: 'bitcoin', entries: ENTRIES, readAt: '2026-12-14T00:00:00Z', refused }).then((facts) => ({ facts, asked: r.asked }));
};
const substance = (f) => ({ network: f.network, history: f.history, utxos: f.utxos, scripts: f.scripts, transactions: f.transactions });

test('PASSING: on the real answers of each server the reader gives the proof\'s unspent output, and the module its level', async () => {
  for (const [name, record] of Object.entries(RECORDS)) {
    const { facts } = await read(record);
    assert.deepEqual(facts.utxos, KIT_FACTS.utxos, name);
    assert.deepEqual(facts.scripts.map((s) => [s.tx_count, s.spend_count]), [[2, 1], [1, 0]], `${name}: the old address received and spent once, the new one received once`);
    const report = JSON.parse(scan_address_list(JSON.stringify(facts), ADDRESSES.join('\n'), 'bitcoin'));
    assert.equal(report.outputs.length, 1, name);
    assert.equal(report.outputs[0].outpoint, AFTER.outputs[0].outpoint, name);
    assert.equal(report.outputs[0].level, AFTER.outputs[0].level, name);
  }
});

test('BREAKING: another transaction\'s bytes under a listed txid are refused by the module, and the real 429 page leaves an address out or fails the reading', async () => {
  const record = RECORDS['blockstream.info'];
  const txid = KIT_FACTS.utxos[0].outpoint.split(':')[0];
  const other = readFileSync(join(KIT, PROOF, '1-first', 'tx-1.hex'), 'utf8').trim();
  assert.notEqual(other, record.answers[`/tx/${txid}/hex`].text.trim());
  const { facts } = await read(record, { [`/tx/${txid}/hex`]: { status: 200, text: other } });
  assert.throws(() => scan_address_list(JSON.stringify(facts), ADDRESSES.join('\n'), 'bitcoin'), /does not match the transaction/);
  // mempool.space's 429, as it came: an HTML page.
  const limited = { [`/address/${ADDRESSES[1]}/utxo`]: { status: 429, text: REAL_429 } };
  await assert.rejects(read(record, limited), (e) => e instanceof FactsUnreadable && e.status === 429);
  const refused = [];
  const partial = await read(record, limited, refused);
  assert.deepEqual(refused, [ADDRESSES[1]]);
  assert.deepEqual(partial.facts.utxos, [], 'nothing of the address the server refused');
  assert.equal(partial.facts.scripts.length, 1);
});

test('NEUTRAL: mempool.space and blockstream.info give the page the same facts', async () => {
  const [m, b] = await Promise.all(Object.values(RECORDS).map((r) => read(r)));
  assert.deepEqual(substance(m.facts), substance(b.facts));
  assert.equal(m.asked.length, b.asked.length, 'the same questions to both');
});

test('INVERSE: the transaction the page lists is in the facts the app read for the proof, byte for byte', async () => {
  for (const [name, record] of Object.entries(RECORDS)) {
    const { facts } = await read(record);
    assert.ok(facts.transactions.length >= 1, name);
    for (const t of facts.transactions) {
      const kit = KIT_FACTS.transactions.find((k) => k.txid === t.txid);
      assert.ok(kit, `${name}: ${t.txid}`);
      assert.deepEqual(t, kit, name);
    }
  }
});

test('DERIVED: every request stays under the server\'s address, follows no redirect and sends nothing of the visitor', async () => {
  for (const [name, record] of Object.entries(RECORDS)) {
    const { asked } = await read(record);
    for (const { url, init } of asked) {
      assert.ok(url.startsWith(`${record.upstream}/`), `${name}: ${url}`);
      assert.equal(init.redirect, 'error', name);
      assert.equal(init.credentials, 'omit', name);
      assert.equal(init.referrerPolicy, 'no-referrer', name);
      assert.equal(init.cache, 'no-store', name);
    }
    // Two addresses: the tip twice and its block, three or four requests an address, one transaction.
    // Fixed in 0.1.3 (lot suite-a): and the five the tip's check asks on the main network, as the kit's
    // sources ask them (the block at its height, its header, its first txid, that transaction, its
    // Merkle proof): the bound grows by these five, no more (web/fix3-suite-tip.test.mjs counts them).
    assert.ok(asked.length <= 17, `${name}: ${asked.length} requests`);
    assert.equal(new Set(asked.map((a) => a.url)).size, asked.length - 1, `${name}: only the tip is asked twice`);
  }
});
