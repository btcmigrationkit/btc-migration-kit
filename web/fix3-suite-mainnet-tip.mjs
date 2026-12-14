// A tip of the main network as a server gave it, for the tests whose fake Esplora serves the main
// network: since 0.1.3 the page's reader checks its tip as the kit's sources do (the block held at
// its height, its header's work, its first transaction under a Merkle proof; web/esplora-facts.js),
// so a fake tip no longer passes. The answers are those mempool.space and blockstream.info gave the
// kit's own Esplora reading on 2026-12-14, recorded for the correction of the third audit
// (crates/bmk-sources/tests/audit3_serveur_data/): block 980,050 and block 980,048. Not a test:
// the tests import it (web/fix3-suite-tip.test.mjs, and the fake servers of web/audit3-page.test.mjs
// and web/fix3-secrets.test.mjs).

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const DATA = join(dirname(fileURLToPath(import.meta.url)), '..', 'crates', 'bmk-sources', 'tests', 'audit3_serveur_data');

/** The recording of `server` ('mempool.space' or 'blockstream.info') the kit's Esplora reading made. */
export function recording(server) {
  return JSON.parse(readFileSync(join(DATA, `proof-${server.replace('.', '-')}.json`), 'utf8'));
}

/** The text of an answer of a recording, whatever form it was kept in (raw bytes are kept as hex). */
const textOf = (a) => a.text ?? a.hex;

/**
 * The tip a recording names and the answers the page's reader asks of it, by path without the
 * leading slash: the tip's hash, its block, the block at its height, its header, its first txid,
 * that transaction in hex and its Merkle proof. `tip` is { height, hash }, `coinbase` the first txid.
 */
export function mainnetTip(server = 'mempool.space') {
  const { answers } = recording(server);
  const hash = textOf(answers['/blocks/tip/hash']);
  const height = JSON.parse(textOf(answers[`/block/${hash}`])).height;
  const coinbase = textOf(answers[`/block/${hash}/txid/0`]);
  const routes = {
    'blocks/tip/hash': hash,
    [`block/${hash}`]: JSON.stringify({ id: hash, height }),
    [`block-height/${height}`]: textOf(answers[`/block-height/${height}`]),
    [`block/${hash}/header`]: textOf(answers[`/block/${hash}/header`]),
    [`block/${hash}/txid/0`]: coinbase,
    [`tx/${coinbase}/hex`]: textOf(answers[`/tx/${coinbase}/raw`]),
    [`tx/${coinbase}/merkle-proof`]: textOf(answers[`/tx/${coinbase}/merkle-proof`]),
  };
  return { tip: { height, hash }, coinbase, routes };
}
