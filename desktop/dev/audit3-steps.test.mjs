// Third audit, the window's steps and what its screens say, in a real browser: the codes drawn for
// the signer read back into the exact transaction, the "Your signer must show" box held to what the
// transaction pays, a signer's answer given under the wrong transaction, going back and changing the
// wallet or the facts, "Raise the fee" on a plan cut in several transactions, and the confirmations the
// last screen names. The window's own page runs in a headless Chrome in front of the real kit
// (audit3-bench.mjs); the wallets, the facts and the signed answers are the vectors' (regtest, test
// keys); the facts read "after" are the vectors' with the outputs each case says confirmed.
//
//   CHROME_BIN=... AUDIT3_NODE_MODULES=... node --test desktop/dev/audit3-steps.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bbqrBytes, chrome, openFile, personalState, readPsbt, readQrModules, scriptOfAddress, startWindow, textOf, toFinalized, toPlan, toReport, toSign, urBytes, vcase } from './audit3-bench.mjs';

const one = vcase('wpkh-at-rest');
const two = vcase('wpkh-per-cluster');
const SIGNERS = ['coldcard-q', 'coldcard-mk4', 'keystone-3-pro', 'passport', 'jade', 'seedsigner', 'krux', 'sparrow', 'bitcoin-core'];
// Corrected in 0.1.3 (lot suite-b): the window writes the groups of an amount's digits apart by a narrow
// no-break space (U+202F), never a comma; `spaced` is the same amount in a text whose white space was made
// one space.
const n = (x) => Number(x).toLocaleString('en-US').replace(/,/g, '\u202f');
const spaced = (x) => n(x).replace(/\u202f/g, ' ');

const win = await startWindow();
const browser = await chrome().catch((e) => { win.stop(); throw e; });
test.after(async () => {
  await browser.close();
  win.stop();
});

/**
 * The codes drawn for transaction `t` over `count` frames the page draws one after the other, its own
 * nextFrame run `count` times in one go: the page's timer, which also turns the frames every 400 ms, cannot
 * come in between and skip a part (on a slower machine it did, the test then seeing 3 parts of 4). Each code
 * is read back from the modules the page draws (readQrModules, on every system), and from its picture by the
 * browser's own QR reader where the browser has one (BarcodeDetector: Chrome on macOS; Chrome on Linux has
 * none): `picture` is that reading, null without the reader.
 * Corrected in 0.1.3 (lot suite-b): before, the picture alone was read, one frame at a time.
 */
const readCodes = async (page, t, count) => {
  const frames = await page.evaluate(async ({ index, count }) => {
    const shots = [];
    for (let k = 0; k < count; k += 1) {
      window.kitWindow.nextFrame();
      const svg = document.querySelector(`[data-p-qr="${index}"] svg`);
      shots.push({ size: Number(svg.getAttribute('viewBox').split(' ')[2]), d: svg.querySelector('path').getAttribute('d'), svg: svg.cloneNode(true) });
    }
    const detector = typeof BarcodeDetector === 'undefined' ? null : new BarcodeDetector({ formats: ['qr_code'] });
    const out = [];
    for (const { size, d, svg } of shots) {
      let picture = null;
      if (detector) {
        const scale = 6;
        svg.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
        svg.setAttribute('width', size * scale);
        svg.setAttribute('height', size * scale);
        const image = new Image();
        image.src = `data:image/svg+xml;base64,${btoa(new XMLSerializer().serializeToString(svg))}`;
        await image.decode();
        const canvas = document.createElement('canvas');
        canvas.width = (size + 8) * scale;
        canvas.height = (size + 8) * scale;
        const g = canvas.getContext('2d');
        g.fillStyle = '#fff';
        g.fillRect(0, 0, canvas.width, canvas.height);
        g.drawImage(image, 4 * scale, 4 * scale);
        picture = (await detector.detect(canvas)).map((x) => x.rawValue);
      }
      out.push({ size, d, picture });
    }
    return out;
  }, { index: t, count });
  return frames.map(({ size, d, picture }) => ({
    text: readQrModules(size, [...d.matchAll(/M(\d+) (\d+)h1v1h-1z/g)].map((m) => [Number(m[2]), Number(m[1])])),
    picture,
  }));
};

/** What the "Your signer must show" box of transaction `t` says: each amount and address, and the fee. */
const mustShow = (page, t) => page.evaluate((index) => {
  const box = document.querySelector(`[data-must-show="${index}"]`);
  return {
    outputs: [...box.querySelectorAll('li')].map((li) => ({ sats: li.querySelector('b').textContent, address: li.querySelector('.mono').textContent })),
    fee: box.querySelector('p').textContent,
  };
}, t);

test('PASSING: for every signer, the code drawn reads back into the exact transaction, and "Your signer must show" is what that transaction pays', async (t) => {
  const page = await browser.newPage();
  await toReport(page, win.origin, two);
  await toPlan(page, two);
  const plan = await personalState(page, (p) => p.plan.value);
  assert.equal(plan.digest, JSON.parse(two.plan.text).digest, 'the plan of the vectors');
  assert.equal(plan.transactions.length, 2);
  await toSign(page, two, SIGNERS[0]);
  const read = [];
  const pictures = new Set();
  for (const signer of SIGNERS) {
    await page.click(`[data-p-signer="${signer}"]`);
    await page.click('[data-action="p-write-psbts"]');
    await page.waitForSelector('[data-must-show="1"]');
    const psbts = await personalState(page, (p) => p.psbts.psbts);
    assert.equal(psbts.length, 2);
    for (let i = 0; i < psbts.length; i += 1) {
      const bytes = Buffer.from(psbts[i].base64, 'base64');
      const psbt = readPsbt(bytes);
      // The transaction in the PSBT is the plan's, and the box beside the code says what it pays.
      const planned = plan.transactions[i];
      assert.deepEqual(psbt.tx.outputs, planned.outputs.map((o) => ({ value: o.value_sats, script: o.script_pubkey })), `${signer} tx ${i + 1}: outputs`);
      assert.deepEqual(psbt.tx.inputs, planned.inputs.map((x) => x.outpoint), `${signer} tx ${i + 1}: inputs`);
      assert.equal(psbt.fee, planned.fee_sats, `${signer} tx ${i + 1}: fee`);
      const box = await mustShow(page, i);
      assert.deepEqual(box.outputs.map((o) => ({ value: o.sats, script: scriptOfAddress(o.address) })), psbt.tx.outputs.map((o) => ({ value: `${n(o.value)} sats`, script: o.script })), `${signer} tx ${i + 1}: the box`);
      assert.equal(box.fee, `and ${n(psbt.fee)} sats of fee. If it shows another address, stop: do not sign.`);
      if (!psbts[i].qr) {
        assert.equal(await page.locator(`[data-p-qr="${i}"]`).count(), 0, `${signer}: no code`);
        read.push(`${signer} tx ${i + 1}: file only`);
        continue;
      }
      // Every part of the code, as drawn in turn over one whole turn of its frames, read back; then the parts
      // read back.
      const parts = psbts[i].qr.parts;
      const seen = new Set();
      const frames = await readCodes(page, i, parts.length);
      for (const frame of frames) {
        if (frame.picture) {
          assert.equal(frame.picture.length, 1, `${signer} tx ${i + 1}: one code read from the picture`);
          assert.equal(frame.picture[0].toUpperCase(), frame.text.toUpperCase(), `${signer} tx ${i + 1}: the picture reads as its modules do`);
        }
        const at = parts.findIndex((x) => x.toUpperCase() === frame.text.toUpperCase());
        assert.notEqual(at, -1, `${signer} tx ${i + 1}: the picture is one of the parts`);
        seen.add(at);
      }
      assert.equal(seen.size, parts.length, `${signer} tx ${i + 1}: every part was drawn: ${seen.size} of ${parts.length} parts in ${frames.length} frames drawn one after the other`);
      if (frames.some((f) => f.picture === null)) pictures.add('this Chrome has no BarcodeDetector (Chrome on Linux): the codes were read from the modules the page draws, not from their pictures');
      const carried = psbts[i].qr.kind === 'bbqr' ? await bbqrBytes(parts) : urBytes(parts);
      assert.ok(carried.bytes.equals(bytes), `${signer} tx ${i + 1}: the code carries the PSBT, byte for byte`);
      read.push(`${signer} tx ${i + 1}: ${psbts[i].qr.kind}, ${parts.length} part(s), type ${carried.type}`);
    }
  }
  t.diagnostic([...read, ...pictures].join('\n'));
  await page.close();
});

test('DERIVED: the plan\'s card, the finalize step and the file saved name the amounts of the transaction finalized', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, one);
  await toPlan(page, one);
  const planned = JSON.parse(one.plan.text).transactions[0];
  const out = planned.outputs.reduce((m, o) => m + o.value_sats, 0);
  const moved = planned.inputs.reduce((m, x) => m + x.value_sats, 0);
  assert.equal(moved - out, planned.fee_sats);
  const card = (await textOf(page, 'main')).replace(/\s+/g, ' ');
  assert.match(card, new RegExp(`Moving ${spaced(moved)} sats`, 'i'));
  assert.match(card, new RegExp(`Fees ${spaced(planned.fee_sats)} sats at 2 sat/vB`, 'i'));
  await toSign(page, one);
  await toFinalized(page, one);
  const done = await personalState(page, (p) => p.finalized[0]);
  assert.equal(done.hex, one.finalized[0].hex, 'the vectors\' transaction, to the byte');
  const shown = (await textOf(page, '[data-p-tx="0"]')).replace(/\s+/g, ' ');
  assert.match(shown, new RegExp(`Sends ${spaced(out)} sats`, 'i'));
  assert.match(shown, new RegExp(`Fee ${spaced(planned.fee_sats)} sats`, 'i'));
  const [download] = await Promise.all([page.waitForEvent('download'), page.click('[data-action="p-save-tx-0"]')]);
  const { readFileSync } = await import('node:fs');
  assert.equal(readFileSync(await download.path(), 'utf8'), `${one.finalized[0].hex}\n`);
  await page.close();
});

test('BREAKING: a signer\'s answer given under the other transaction of the plan is refused, and nothing is finalized', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, two);
  await toPlan(page, two);
  await toSign(page, two);
  await page.fill('[data-input="p-answer-0"]', two.answers[1].join('\n'));
  await page.click('[data-action="p-paste-0"]');
  await page.click('[data-next="migrate-finalize"]');
  await page.click('[data-action="p-finalize-0"]');
  await page.waitForSelector('[data-error]');
  assert.match(await textOf(page, '[data-error]'), /another transaction/);
  assert.deepEqual(await personalState(page, (p) => p.finalized), {});
  assert.equal(await page.locator('[data-action^="p-broadcast"], [data-action="p-save-tx-0"]').count(), 0);
  await page.close();
});

test('NEUTRAL: going back and reading another wallet, or other facts, leaves nothing of the plan, the answers or the transaction', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, one);
  await toPlan(page, one);
  await toSign(page, one);
  await toFinalized(page, one);
  const later = (p) => ({ plan: Boolean(p.plan), psbts: Boolean(p.psbts), answers: Object.keys(p.answers).length, finalized: Object.keys(p.finalized).length, sent: Object.keys(p.sent).length, confirm: p.confirm, after: Boolean(p.after), earlier: p.earlier.length });
  const NOTHING = { plan: false, psbts: false, answers: 0, finalized: 0, sent: 0, confirm: null, after: false, earlier: 0 };
  assert.deepEqual(await personalState(page, later), { ...NOTHING, plan: true, psbts: true, answers: 1, finalized: 1 });
  // Another wallet: the destination's descriptor alone.
  await page.click('[data-step="wallet"]');
  await page.fill('[data-input="wallet-text"]', `${one.destination}\n`);
  await page.click('[data-action="read-wallet"]');
  await page.waitForFunction(() => window.kitWindow.personal.wallet?.descriptors.length === 1);
  assert.deepEqual(await personalState(page, (p) => ({ facts: p.facts, report: p.report, source: p.source, form: p.form })), { facts: null, report: null, source: null, form: null });
  assert.deepEqual(await personalState(page, later), NOTHING);
  assert.equal(await page.locator('.step.done').count(), 1, 'only the wallet step is done');
  await page.click('[data-step="migrate-finalize"]');
  assert.match(await textOf(page, 'main'), /No plan yet/);
  // The first wallet again, up to its transaction prepared; then other facts for it (those read after the migration).
  await page.click('[data-step="wallet"]');
  await page.fill('[data-input="wallet-text"]', `${one.descriptors.join('\n')}\n${one.destination}\n`);
  await page.click('[data-action="read-wallet"]');
  await page.waitForFunction(() => window.kitWindow.personal.wallet?.descriptors.length === 2);
  await page.click('[data-next="chain"]');
  await openFile(page, '[data-open="p-facts"]', 'facts.json', one.facts);
  await page.click('[data-next="report"]');
  await toPlan(page, one);
  await toSign(page, one);
  assert.deepEqual(await personalState(page, later), { ...NOTHING, plan: true, psbts: true });
  await page.click('[data-step="chain"]');
  await openFile(page, '[data-open="p-facts"]', 'other-facts.json', one.after.facts);
  await page.waitForFunction((tip) => window.kitWindow.personal.report?.value.facts.tip.height === tip, JSON.parse(one.after.facts).tip.height);
  assert.deepEqual(await personalState(page, later), NOTHING);
  await page.close();
});

/** The facts read after a migration: the vectors', with `utxos` and the tip at `height`. */
function factsAfter(c, height, utxos) {
  const f = JSON.parse(c.after.facts);
  f.tip.height = height;
  f.tip.hash = height.toString(16).padStart(64, '0');
  f.utxos = utxos;
  return JSON.stringify(f);
}

// Fixed in 0.1.3: Raise the fee makes the plan again from the newest chain data the window holds (here
// the facts read after), so that only the transaction still waiting is made again; and the check after
// holds each transaction to whichever of its versions arrived (personal.js raiseFee, holdVersions,
// checkAfter).
test('BREAKING: on a plan of two transactions, a fee raised after the first confirmed still ends on "The migration is complete"', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, two);
  await toPlan(page, two);
  const first = await personalState(page, (p) => p.plan.value);
  const before = JSON.parse(two.facts).utxos;
  const kept = before.find((u) => u.outpoint.endsWith(':2'));
  const arrived = (plan, i, height) => ({ height, outpoint: `${plan.transactions[i].txid}:0`, script_pubkey: plan.transactions[i].outputs[0].script_pubkey, value_sats: plan.transactions[i].outputs[0].value_sats });
  // The first transaction confirmed (block 305); the second still waits: its coin is unspent.
  await page.click('[data-step="migrate-after"]');
  await openFile(page, '[data-open="p-facts-after"]', 'after-1.json', factsAfter(two, 310, [kept, before.find((u) => u.outpoint.endsWith(':3')), arrived(first, 0, 305)]));
  await page.waitForSelector('[data-card="p-facts-after"].loaded');
  await page.click('[data-action="p-check-after"]');
  await page.waitForSelector('[data-action="raise-fee-after"]');
  assert.match(await textOf(page, 'main'), /Not complete yet/);
  // The fee raised: the plan made again. Corrected in 0.1.3: this test asserted that the plan made again
  // spends the first transaction's coins too, which its own RED comment called the fault (those coins are
  // spent: that transaction can never be sent). The plan is now made again from the chain as read after,
  // and spends only the coin whose transaction still waits.
  await page.click('[data-action="raise-fee-after"]');
  await page.click('[data-action="make-personal-plan"]');
  await page.waitForSelector('[data-plan-outputs]');
  const second = await personalState(page, (p) => p.plan.value);
  assert.equal(second.context.fee_rate_sat_vb, 3);
  const spends = (plan) => plan.transactions.map((x) => x.inputs.map((y) => y.outpoint));
  assert.deepEqual(spends(second), spends(first).filter((x) => x.some((o) => o.endsWith(':3'))), 'the plan made again spends only the coin still waiting');
  // The replacement of the second transaction (the last of the plan made again) confirmed (block 306):
  // every coin planned is at its new address.
  await page.click('[data-step="migrate-after"]');
  await openFile(page, '[data-open="p-facts-after"]', 'after-2.json', factsAfter(two, 311, [kept, arrived(first, 0, 305), arrived(second, second.transactions.length - 1, 306)]));
  // Corrected in 0.1.3: the facts read after go with the plan they were checked against (lot suite-b,
  // personal.js STEP_FILES): made again, the plan's card is empty until the file opened here is read.
  await page.waitForFunction(() => window.kitWindow.state.files['p-facts-after']?.name === 'after-2.json');
  await page.click('[data-action="p-check-after"]');
  await page.waitForFunction(() => window.kitWindow.personal.after);
  const said = (await textOf(page, 'main')).replace(/\s+/g, ' ');
  const levels = await personalState(page, (p) => p.after.report.value.summary.by_level.EXPOSED_AT_REST.outputs);
  assert.equal(levels, 0, 'no output of the wallet is left with its key visible');
  await page.close();
  assert.match(said, /The migration is complete/, `step 7 says: ${said.match(/Not complete yet[^.]*\.[^.]*\./)?.[0] ?? said.slice(0, 200)}`);
});

test('INVERSE: when a reorganisation undoes the transaction after "complete", checking again says not complete and offers to raise the fee', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, one);
  await toPlan(page, one);
  await page.click('[data-step="migrate-after"]');
  await openFile(page, '[data-open="p-facts-after"]', 'after.json', one.after.facts);
  await page.waitForSelector('[data-card="p-facts-after"].loaded');
  await page.click('[data-action="p-check-after"]');
  await page.waitForFunction(() => window.kitWindow.personal.after);
  assert.match(await textOf(page, 'main'), /The migration is complete/);
  // The chain read once more: the block that held the transaction is gone, the old coins are unspent again.
  const tip = JSON.parse(one.after.facts).tip.height;
  await openFile(page, '[data-open="p-facts-after"]', 'after-reorganised.json', factsAfter(one, tip + 1, JSON.parse(one.facts).utxos));
  await page.waitForFunction(() => window.kitWindow.state.files['p-facts-after'].name === 'after-reorganised.json');
  await page.click('[data-action="p-check-after"]');
  await page.waitForFunction((height) => window.kitWindow.personal.after?.report.value.facts.tip.height === height, tip + 1);
  const said = (await textOf(page, 'main')).replace(/\s+/g, ' ');
  assert.match(said, /Not complete yet A planned output has not arrived/);
  assert.ok(!said.includes('The migration is complete'));
  assert.equal(await page.locator('[data-action="raise-fee-after"]').count(), 1);
  assert.equal(await personalState(page, (p) => p.after.result.ok), false);
  await page.close();
});

// Fixed in 0.1.3: the check keeps the number it was made with (p.after.min), and the last screen writes
// that one (personal.js checkAfter, afterPage).
test('DERIVED: "complete [...] with at least N confirmations" names the number the check was made with', async () => {
  const page = await browser.newPage();
  await toReport(page, win.origin, one);
  await toPlan(page, one);
  const after = JSON.parse(one.after.facts);
  const arrival = Math.max(...after.utxos.map((u) => u.height));
  await page.click('[data-step="migrate-after"]');
  await openFile(page, '[data-open="p-facts-after"]', 'after.json', factsAfter(one, arrival + 1, after.utxos));
  await page.waitForSelector('[data-card="p-facts-after"].loaded');
  await page.fill('[data-input="min-conf"]', '1');
  await page.click('[data-action="p-check-after"]');
  await page.waitForFunction(() => window.kitWindow.personal.after);
  assert.match((await textOf(page, 'main')).replace(/\s+/g, ' '), /The migration is complete Every planned output arrived with at least 1 confirmation;/);
  await page.fill('[data-input="min-conf"]', '6');
  await page.click('[data-step="migrate-plan"]');
  await page.click('[data-step="migrate-after"]');
  const said = (await textOf(page, 'main')).replace(/\s+/g, ' ');
  const table = await textOf(page, '[data-confirmations]');
  await page.close();
  assert.ok(!/The migration is complete Every planned output arrived with at least 6 confirmations/.test(said), `the screen says complete "with at least 6 confirmations" while the arrival table says "${table}"`);
});
