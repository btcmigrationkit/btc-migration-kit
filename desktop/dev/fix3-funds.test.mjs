// Correction of the third audit (funds), the window's side: what the kit now says before signing, as
// the window says it. The window's own functions (ui/plain.js, ui/app.js), no binary, no server.
//
//   node --test desktop/dev/fix3-funds.test.mjs
//
//   PASSING   the kit's verdict on replacing a transaction that waits reaches the person, with the least
//             rate that would do (n° 6);
//   BREAKING  the window never promises a replacement the kit does not;
//   NEUTRAL   a sentence without the kit's verdict keeps the window's words of before;
//   INVERSE   a replacement the kit promises is promised by the window, with its numbers;
//   DERIVED   a plan cut by signature operations has its title and numbers, said once (n° 5).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { planWarning } from '../ui/app.js';
import { planNote } from '../ui/plain.js';

const txid = 'cd'.repeat(32);
const head = `transaction 0 spends aa:1, which ${txid}, a transaction waiting in the mempool, already spends (as the server said when the facts were read): if that is a payment you made, this plan would replace it at a higher fee and the payment would not happen: wait until it confirms, then read the facts again; if it is this migration's own transaction, still waiting, `;
const short = `${head}this plan does not pay enough to replace it: Bitcoin Core 32.1 takes a replacement only if it pays at least 416 sats here (the 378 sats of what it replaces, plus 38 sats for its own size, at a higher rate), and this plan pays 380: make it again at 1.2 sat/vB or more`;
const enough = `${head}this plan replaces it (the fee bump): it pays 756 sats, at least the 378 sats of what it replaces plus 38 sats for its own size, at a higher rate, as Bitcoin Core 32.1 asks of a replacement`;

test('PASSING: the kit\'s verdict on a replacement reaches the person, with the rate that would do', () => {
  const [title, text] = planNote(short);
  assert.equal(title, 'A transaction waiting already spends this');
  assert.match(text, /If it is this migration's own transaction, still waiting, this plan does not pay enough to replace it: /);
  assert.match(text, /at least 416 sats here/);
  assert.match(text, /make it again at 1\.2 sat\/vB or more\.$/);
});

test('BREAKING: the window never promises a replacement the kit does not', () => {
  const [, text] = planNote(short);
  assert.doesNotMatch(text, /this plan replaces it/);
  assert.doesNotMatch(text, /as Raise the fee does/);
});

test('NEUTRAL: a sentence without the kit\'s verdict keeps the window\'s words of before', () => {
  const [title, text] = planNote(head.replace(/; if it is this migration's own transaction, still waiting, $/, ''));
  assert.equal(title, 'A transaction waiting already spends this');
  assert.match(text, /^Transaction 1 of the plan spends aa:1, which a transaction waiting in the mempool \(cdcdcdcdcd…cdcdcdcdcd\) already spends/);
  assert.match(text, /read the chain again\.$/);
  assert.doesNotMatch(text, /migration's own transaction/);
});

test('INVERSE: a replacement the kit promises is promised by the window, with its numbers', () => {
  const [, text] = planNote(enough);
  assert.match(text, /If it is this migration's own transaction, still waiting, this plan replaces it \(the fee bump\): it pays 756 sats, at least the 378 sats/);
});

test('DERIVED: a plan cut by signature operations has its title and numbers, said once', () => {
  assert.deepEqual(planWarning({ cut_by_signature_operations: { transactions: [0, 1], max_sigops: 2500 } }), [
    'Several transactions',
    'Transactions 1 to 2: one transaction for these outputs would spend scripts holding more than the 2,500 signature operations a node relays in one transaction, so the plan makes 2, each signed and broadcast on its own.',
  ]);
  // The kit's sentence for the same cut is left to the plan's own banner, as the cut by weight is.
  const said = 'transactions 0 to 1: one transaction for these outputs would spend scripts holding more than the 2,500 signature operations a node relays in one transaction, so the plan makes 2 transactions, each signed and broadcast on its own';
  assert.equal(planNote(said), null);
  assert.equal(planNote(said.replace('would spend scripts holding more than the 2,500 signature operations', 'would weigh more than the 400,000 weight units')), null);
});
