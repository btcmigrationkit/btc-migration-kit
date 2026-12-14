// Found by the matrix on the main network (2026-12-14), 0.1.3: when the only coins whose key is
// visible or not known are of 10,000 sats or less, the kit now says so ("nothing to move: the N
// output(s) exposed at rest or undetermined are of 10,000 sats or less ..."); the window turns that
// into its own sentence, with the tick that moves them.
//
//   PASSING  the kit's new refusal reads as "Nothing to move", naming the outputs and the tick
//   NEUTRAL  the refusal of a wallet with nothing exposed or undetermined reads as before
//
// node --test desktop/dev/fix3-matrix-small.test.mjs (no binary, no browser)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { plainRefusal, SMALL } from '../ui/plain.js';

const KIT = (n) =>
  `nothing to move: the ${n} output(s) exposed at rest or undetermined are of 10,000 sats or less, which stay unless the small outputs are included (--include-small)`;

test('PASSING: the kit refusing because every exposed or not known output is small reads as Nothing to move, with the tick that moves them', () => {
  const one = plainRefusal('plan', { message: KIT(1) });
  assert.equal(one.title, 'Nothing to move');
  assert.match(one.message, new RegExp(`^The output whose key is visible on chain or not known is ${SMALL} or less, and stays unless you tick Move outputs of ${SMALL} or less too\\.$`));
  const two = plainRefusal('plan', { message: KIT(2) });
  assert.match(two.message, /^The 2 outputs whose key is visible on chain or not known are /);
  assert.doesNotMatch(two.message, /--include-small/, 'the window names its tick, not the command line option');
});

test('NEUTRAL: a wallet with nothing exposed or not known reads as it did', () => {
  const r = plainRefusal('plan', { message: 'nothing to move: no output is exposed at rest or undetermined' });
  assert.equal(r.title, 'Nothing to move');
  assert.match(r.message, /^No output of this wallet has its key visible on chain/);
});
