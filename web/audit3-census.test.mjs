// Audit 3, scope "classification": the exposure counters of the site, held to their source.
//
// web/data/exposure-census.json names its source: one file of btc-exposure-index at one commit, with
// its SHA-256. That file is copied beside this test as it was read on 2026-12-14 (CC0-1.0):
//
//   curl -s https://raw.githubusercontent.com/duncan0k/btc-exposure-index/5341665daec6f7be7b150af6f1c70b463f480c57/results/975019/utxo-census-stats.json
//
// The block was read the same day on a public explorer (one request each):
//
//   curl -s https://mempool.space/api/block-height/975019
//     0000000000000000000158c9898f947463d71d98c97f1dad1639e25114a1dae6
//   curl -s https://mempool.space/api/block/0000000000000000000158c9898f947463d71d98c97f1dad1639e25114a1dae6
//     "height":975019,"timestamp":1794111907
//
//   PASSING   the copy has the SHA-256 the census records, at the commit and path its address names,
//             and describes the same block; the three levels, recomputed here from the source's
//             classes, are the census's, satoshi for satoshi, output for output, script for script;
//   BREAKING  a census whose first counter is one satoshi off, or that moves one output between two
//             levels, no longer matches the source;
//   NEUTRAL   the block of the census is the block the explorer names at that height, at that time;
//   INVERSE   the three levels add up to the source's total, which is the unspent output set and not
//             the issuance: 230.13626006 BTC less than the subsidies issued up to the block;
//   DERIVED   the pages write 7,164,754 BTC and 35.63 %, 12,941,835 BTC and 64.36 %, 2,618 BTC and
//             0.01 %, and the three shares as written add up to 100.00 %.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { checkCensus, figures, loadCensus } from './census.mjs';

const SOURCE_BYTES = readFileSync(new URL('./audit3-census/utxo-census-stats.json', import.meta.url));
const source = JSON.parse(SOURCE_BYTES.toString('utf8'));
const census = loadCensus();
const COUNTS = [['sats', 'amount_sats'], ['outputs', 'utxo_count'], ['scripts', 'distinct_keys']];

/** The three BIP 362 levels from the source's classes, by the mapping the census states: exposed keys
 * and scripts are visible, keys the curve check refuses and unrecognised types are unknown, the rest
 * is visible when spent. */
function levelsOf(s) {
  const out = { visible: {}, spend: {}, unknown: {} };
  for (const [ours, theirs] of COUNTS) {
    let exposed = 0;
    let refused = 0;
    let total = 0;
    for (const [name, c] of Object.entries(s.classes)) {
      total += c[theirs];
      exposed += c[`exposed_${theirs}`];
      refused += c.curve_validation?.invalid?.[theirs] ?? 0;
      if (name === 'other') assert.equal(c[`exposed_${theirs}`], 0);
    }
    const other = s.classes.other[theirs];
    out.visible[ours] = exposed - refused;
    out.unknown[ours] = other + refused;
    out.spend[ours] = total - out.visible[ours] - out.unknown[ours];
  }
  return out;
}

/** The subsidies of blocks 0 to `height`, in satoshis. */
function issued(height) {
  let left = BigInt(height + 1);
  let subsidy = 5_000_000_000n;
  let sum = 0n;
  while (left > 0n && subsidy > 0n) {
    const blocks = left > 210_000n ? 210_000n : left;
    sum += blocks * subsidy;
    left -= blocks;
    subsidy /= 2n;
  }
  return sum;
}

test('PASSING: the census is the source file it names, and its three levels are the ones that file gives', () => {
  assert.deepEqual(checkCensus(census), []);
  assert.equal(createHash('sha256').update(SOURCE_BYTES).digest('hex'), census.source.sha256);
  assert.equal(census.source.url, 'https://github.com/duncan0k/btc-exposure-index/blob/5341665daec6f7be7b150af6f1c70b463f480c57/results/975019/utxo-census-stats.json');
  assert.equal(source.snapshot.base_hash, census.block_hash);
  assert.equal(source.basis, `UTXO set as of height ${census.height} (dumptxoutset)`);
  assert.equal(source.complete, true);
  assert.deepEqual(census.levels, levelsOf(source));
  assert.deepEqual(census.total, { sats: source.total_amount_sats, outputs: source.parsed_coin_count, scripts: source.distinct_scripts_total });
  // The source's own totals say the same as its classes.
  assert.equal(source.totals.amount_sats, source.total_amount_sats);
  assert.equal(source.totals.utxo_count, source.snapshot.coins_count);
});

test('BREAKING: a census one satoshi or one output away from the source is told apart', () => {
  const off = structuredClone(census);
  off.levels.visible.sats += 1;
  off.levels.spend.sats -= 1;
  assert.deepEqual(checkCensus(off), [], 'it still adds up');
  assert.notDeepEqual(off.levels, levelsOf(source));
  const moved = structuredClone(census);
  moved.levels.unknown.outputs -= 1;
  moved.levels.visible.outputs += 1;
  assert.notDeepEqual(moved.levels, levelsOf(source));
  // And one that does not add up is refused by the build's own check.
  const short = structuredClone(census);
  short.levels.spend.sats -= 1;
  assert.equal(checkCensus(short).length, 1);
});

test('NEUTRAL: the block of the census is the block of that height, at that time', () => {
  assert.equal(census.height, 975019);
  assert.equal(census.block_hash, '0000000000000000000158c9898f947463d71d98c97f1dad1639e25114a1dae6');
  assert.equal(Date.parse(census.block_time) / 1000, 1794111907);
  assert.equal(census.network, 'bitcoin');
});

test('INVERSE: the three levels add up to the unspent output set at the block, 230.13626006 BTC under the issuance', () => {
  for (const [ours] of COUNTS) {
    assert.equal(census.levels.visible[ours] + census.levels.spend[ours] + census.levels.unknown[ours], census.total[ours], ours);
  }
  assert.equal(issued(census.height), 2_010_943_750_000_000n);
  assert.equal(issued(census.height) - BigInt(census.total.sats), 23_013_626_006n);
});

test('DERIVED: the pages write the three counters and their shares as the census gives them', () => {
  const plain = (s) => s.replace(/[  ]/g, ' ');
  const en = figures(census, 'en').levels;
  assert.deepEqual([en.visible.btc, en.visible.share], ['7,164,754', '35.63%']);
  assert.deepEqual([en.spend.btc, en.spend.share], ['12,941,835', '64.36%']);
  assert.deepEqual([en.unknown.btc, en.unknown.share], ['2,618', '0.01%']);
  const fr = figures(census, 'fr').levels;
  assert.deepEqual([plain(fr.visible.btc), plain(fr.visible.share)], ['7 164 754', '35,63 %']);
  const shares = ['visible', 'spend', 'unknown'].map((k) => Number(en[k].share.replace('%', '')));
  assert.equal(Math.round(shares.reduce((a, b) => a + b, 0) * 100), 10000);
  // Exact shares, to the sixth decimal of a percent.
  const exact = (k) => ((100 * census.levels[k].sats) / census.total.sats).toFixed(6);
  assert.deepEqual(['visible', 'spend', 'unknown'].map(exact), ['35.629221', '64.357758', '0.013020']);
});
